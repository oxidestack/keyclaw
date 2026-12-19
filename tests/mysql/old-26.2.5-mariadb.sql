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
  `DETAILS_JSON` longtext CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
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
  `AUTHENTICATOR_FLOW` tinyint(1) NOT NULL DEFAULT 0,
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
('020cfc42-d31b-4e71-8e0c-3ec8731461da',NULL,'auth-username-password-form','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','9fa5d805-51b3-4004-b74c-866a6f820391',0,10,0,NULL,NULL),
('0586a6e3-aad0-4ea5-9610-aabcf101250c',NULL,'reset-password','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','ac07200b-7441-4b68-b283-4975fbc1c820',0,30,0,NULL,NULL),
('0ea0d5d3-28f0-4784-ba5d-51bdb6ef8e6f',NULL,'idp-email-verification','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','17770ef0-0eca-45b1-99a8-eb25360487b9',2,10,0,NULL,NULL),
('1131c2a4-662c-4e6b-a5a4-11ae378353f8',NULL,'auth-spnego','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','2df7c04e-6579-496e-b657-446a2fe7cdc4',3,20,0,NULL,NULL),
('158c6640-670f-495e-b172-50ebe35cb224',NULL,NULL,'79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','ac07200b-7441-4b68-b283-4975fbc1c820',1,40,1,'899e4757-2b6f-4b10-bc1d-d0a1bd794c02',NULL),
('194ebcaa-48f4-4b3b-85ae-290f3db9040f',NULL,'http-basic-authenticator','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','ac9964b8-8527-42c9-981e-231c2063ad2c',0,10,0,NULL,NULL),
('1ac36c4d-8163-4b85-bd7b-ee7397b80ad3',NULL,'auth-otp-form','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','42a9d601-c27f-450d-8125-c90eab59f8ad',0,20,0,NULL,NULL),
('2eecb27b-f408-4811-86be-2caf72b9df6c',NULL,'conditional-user-configured','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','48d3f531-1b61-42c0-8b41-452593d1518f',0,10,0,NULL,NULL),
('32d449c1-a884-491d-996c-18743be1c154',NULL,'registration-terms-and-conditions','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','a52b695b-4df6-4613-b633-6ce149d8c332',3,70,0,NULL,NULL),
('3742bb44-7d3d-4259-a5fe-3461a7da7c6c',NULL,'direct-grant-validate-password','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','07a44386-617a-4943-8aee-720f470b3a74',0,20,0,NULL,NULL),
('4096e0e2-53f9-4e3e-85a5-49c006686277',NULL,'idp-create-user-if-unique','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','694f9104-2c77-4358-b17e-6a5e35b5bdf8',2,10,0,NULL,'2a92a25d-0f74-4e63-a99a-257d6676ec98'),
('4521b695-e642-4fbf-8f0f-98b6fbed4cad',NULL,NULL,'79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','17770ef0-0eca-45b1-99a8-eb25360487b9',2,20,1,'8085112b-e62f-4463-8fb4-1636ad85ebc3',NULL),
('4e54b616-027d-4972-ac69-dfee78cc8f0e',NULL,'registration-page-form','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','26905ec4-7b00-4f5c-b4a6-e24edeaf695f',0,10,1,'a52b695b-4df6-4613-b633-6ce149d8c332',NULL),
('4e6146a7-9512-44b2-a575-565f8e9d8a2a',NULL,'client-x509','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','ee96d8fd-cb23-421e-9c7a-33257f1f62cc',2,40,0,NULL,NULL),
('4eabc6c0-a18e-4262-a872-f47dd93bf02a',NULL,'registration-password-action','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','a52b695b-4df6-4613-b633-6ce149d8c332',0,50,0,NULL,NULL),
('51ae461e-5f8c-4608-9f17-7cb94521154f',NULL,'direct-grant-validate-username','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','07a44386-617a-4943-8aee-720f470b3a74',0,10,0,NULL,NULL),
('51ffcfec-1f4c-4bd3-8b64-1a0ccd999de5',NULL,'idp-review-profile','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','83887762-4ef6-49c2-92c1-90d697de11f1',0,10,0,NULL,'d97d1866-3059-4449-be42-86ed454d7190'),
('5558c812-f4d4-491f-87f0-91afcf40a813',NULL,'idp-confirm-link','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','f4eba3d0-ab83-4f51-9966-eed85f4c61f4',0,10,0,NULL,NULL),
('5a9a8f1c-6efb-4521-912e-b3717abd1c60',NULL,NULL,'79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','83887762-4ef6-49c2-92c1-90d697de11f1',0,20,1,'694f9104-2c77-4358-b17e-6a5e35b5bdf8',NULL),
('60800711-53db-4ad8-af5b-bb601a9c6f44',NULL,'auth-cookie','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','2df7c04e-6579-496e-b657-446a2fe7cdc4',2,10,0,NULL,NULL),
('61939329-f7f2-47d1-ba04-95813a7285ed',NULL,'conditional-user-configured','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','899e4757-2b6f-4b10-bc1d-d0a1bd794c02',0,10,0,NULL,NULL),
('64d8fca9-94c5-450b-8929-0c929aa74219',NULL,'reset-credential-email','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','ac07200b-7441-4b68-b283-4975fbc1c820',0,20,0,NULL,NULL),
('6d283288-faf4-4c67-a84f-7bd91c3bc36d',NULL,'idp-username-password-form','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','8085112b-e62f-4463-8fb4-1636ad85ebc3',0,10,0,NULL,NULL),
('8583a2cc-19fc-4ad9-a88e-0ded5c899cc4',NULL,NULL,'79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','694f9104-2c77-4358-b17e-6a5e35b5bdf8',2,20,1,'f4eba3d0-ab83-4f51-9966-eed85f4c61f4',NULL),
('8de4fb5b-fde1-45b1-996f-a792a26d7303',NULL,'registration-recaptcha-action','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','a52b695b-4df6-4613-b633-6ce149d8c332',3,60,0,NULL,NULL),
('92b38941-fe85-46f3-93b8-c7741ae29c2e',NULL,NULL,'79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','8085112b-e62f-4463-8fb4-1636ad85ebc3',1,20,1,'48d3f531-1b61-42c0-8b41-452593d1518f',NULL),
('9b1337f7-5da2-44b5-a852-bf64f6780e21',NULL,'client-secret','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','ee96d8fd-cb23-421e-9c7a-33257f1f62cc',2,10,0,NULL,NULL),
('b7d7b827-e6ce-4ba3-a3d4-18aba6033fa7',NULL,'conditional-user-configured','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','42a9d601-c27f-450d-8125-c90eab59f8ad',0,10,0,NULL,NULL),
('c93dc289-c0ec-4e86-bf14-f1952d278b20',NULL,'direct-grant-validate-otp','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','fe213e23-c1a1-4b80-9af2-be68c7c3d0b3',0,20,0,NULL,NULL),
('d19aa452-908c-43ba-9836-9c94b2c0f9a7',NULL,NULL,'79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','9fa5d805-51b3-4004-b74c-866a6f820391',1,20,1,'42a9d601-c27f-450d-8125-c90eab59f8ad',NULL),
('d2b5a717-452e-48b6-9843-8f05fd43b60f',NULL,'conditional-user-configured','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','fe213e23-c1a1-4b80-9af2-be68c7c3d0b3',0,10,0,NULL,NULL),
('d3a216cd-7ab9-4bc6-b3e7-416a4ef5283f',NULL,'client-jwt','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','ee96d8fd-cb23-421e-9c7a-33257f1f62cc',2,20,0,NULL,NULL),
('d805fb5c-2580-42aa-b91f-1500a1d9b85e',NULL,'docker-http-basic-authenticator','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','d47eb0f6-aeb6-461f-bdc2-f5e7ddccd197',0,10,0,NULL,NULL),
('e0041a55-cad9-4c1a-aa96-d445828d3fa8',NULL,'reset-otp','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','899e4757-2b6f-4b10-bc1d-d0a1bd794c02',0,20,0,NULL,NULL),
('e6fd68a7-88ce-42aa-84e2-dc05f2e7efd7',NULL,NULL,'79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','2df7c04e-6579-496e-b657-446a2fe7cdc4',2,30,1,'9fa5d805-51b3-4004-b74c-866a6f820391',NULL),
('e7aa9c5a-f06e-4977-a2dc-4dee3e9a1290',NULL,'reset-credentials-choose-user','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','ac07200b-7441-4b68-b283-4975fbc1c820',0,10,0,NULL,NULL),
('e7d1ad53-3ae7-4e73-bd8e-14d859a80d5f',NULL,'client-secret-jwt','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','ee96d8fd-cb23-421e-9c7a-33257f1f62cc',2,30,0,NULL,NULL),
('e81fc0e1-43e5-46d5-a569-6a37d494805d',NULL,'registration-user-creation','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','a52b695b-4df6-4613-b633-6ce149d8c332',0,20,0,NULL,NULL),
('f8a24777-c33c-45e5-afe9-92d7930b6e79',NULL,NULL,'79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','f4eba3d0-ab83-4f51-9966-eed85f4c61f4',0,20,1,'17770ef0-0eca-45b1-99a8-eb25360487b9',NULL),
('fa23e378-2329-4ea0-9d28-e2504ba6f7e3',NULL,'auth-otp-form','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','48d3f531-1b61-42c0-8b41-452593d1518f',0,20,0,NULL,NULL),
('fa551970-92fd-433f-a01b-15f75a6096fa',NULL,'identity-provider-redirector','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','2df7c04e-6579-496e-b657-446a2fe7cdc4',2,25,0,NULL,NULL),
('fec877e8-8fb9-4e8d-8267-856e82735e36',NULL,NULL,'79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','07a44386-617a-4943-8aee-720f470b3a74',1,30,1,'fe213e23-c1a1-4b80-9af2-be68c7c3d0b3',NULL);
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
  `TOP_LEVEL` tinyint(1) NOT NULL DEFAULT 0,
  `BUILT_IN` tinyint(1) NOT NULL DEFAULT 0,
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
('07a44386-617a-4943-8aee-720f470b3a74','direct grant','OpenID Connect Resource Owner Grant','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','basic-flow',1,1),
('17770ef0-0eca-45b1-99a8-eb25360487b9','Account verification options','Method with which to verity the existing account','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','basic-flow',0,1),
('26905ec4-7b00-4f5c-b4a6-e24edeaf695f','registration','Registration flow','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','basic-flow',1,1),
('2df7c04e-6579-496e-b657-446a2fe7cdc4','browser','Browser based authentication','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','basic-flow',1,1),
('42a9d601-c27f-450d-8125-c90eab59f8ad','Browser - Conditional OTP','Flow to determine if the OTP is required for the authentication','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','basic-flow',0,1),
('48d3f531-1b61-42c0-8b41-452593d1518f','First broker login - Conditional OTP','Flow to determine if the OTP is required for the authentication','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','basic-flow',0,1),
('694f9104-2c77-4358-b17e-6a5e35b5bdf8','User creation or linking','Flow for the existing/non-existing user alternatives','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','basic-flow',0,1),
('8085112b-e62f-4463-8fb4-1636ad85ebc3','Verify Existing Account by Re-authentication','Reauthentication of existing account','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','basic-flow',0,1),
('83887762-4ef6-49c2-92c1-90d697de11f1','first broker login','Actions taken after first broker login with identity provider account, which is not yet linked to any Keycloak account','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','basic-flow',1,1),
('899e4757-2b6f-4b10-bc1d-d0a1bd794c02','Reset - Conditional OTP','Flow to determine if the OTP should be reset or not. Set to REQUIRED to force.','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','basic-flow',0,1),
('9fa5d805-51b3-4004-b74c-866a6f820391','forms','Username, password, otp and other auth forms.','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','basic-flow',0,1),
('a52b695b-4df6-4613-b633-6ce149d8c332','registration form','Registration form','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','form-flow',0,1),
('ac07200b-7441-4b68-b283-4975fbc1c820','reset credentials','Reset credentials for a user if they forgot their password or something','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','basic-flow',1,1),
('ac9964b8-8527-42c9-981e-231c2063ad2c','saml ecp','SAML ECP Profile Authentication Flow','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','basic-flow',1,1),
('d47eb0f6-aeb6-461f-bdc2-f5e7ddccd197','docker auth','Used by Docker clients to authenticate against the IDP','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','basic-flow',1,1),
('ee96d8fd-cb23-421e-9c7a-33257f1f62cc','clients','Base authentication for clients','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','client-flow',1,1),
('f4eba3d0-ab83-4f51-9966-eed85f4c61f4','Handle Existing Account','Handle what to do if there is existing account with same email/username like authenticated identity provider','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','basic-flow',0,1),
('fe213e23-c1a1-4b80-9af2-be68c7c3d0b3','Direct Grant - Conditional OTP','Flow to determine if the OTP is required for the authentication','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','basic-flow',0,1);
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
('2a92a25d-0f74-4e63-a99a-257d6676ec98','create unique user config','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d'),
('d97d1866-3059-4449-be42-86ed454d7190','review profile config','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d');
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
('2a92a25d-0f74-4e63-a99a-257d6676ec98','false','require.password.update.after.registration'),
('d97d1866-3059-4449-be42-86ed454d7190','missing','update.profile.on.first.login');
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
  `ENABLED` tinyint(1) NOT NULL DEFAULT 0,
  `FULL_SCOPE_ALLOWED` tinyint(1) NOT NULL DEFAULT 0,
  `CLIENT_ID` varchar(255) DEFAULT NULL,
  `NOT_BEFORE` int(11) DEFAULT NULL,
  `PUBLIC_CLIENT` tinyint(1) NOT NULL DEFAULT 0,
  `SECRET` varchar(255) DEFAULT NULL,
  `BASE_URL` varchar(255) DEFAULT NULL,
  `BEARER_ONLY` tinyint(1) NOT NULL DEFAULT 0,
  `MANAGEMENT_URL` varchar(255) DEFAULT NULL,
  `SURROGATE_AUTH_REQUIRED` tinyint(1) NOT NULL DEFAULT 0,
  `REALM_ID` varchar(36) DEFAULT NULL,
  `PROTOCOL` varchar(255) DEFAULT NULL,
  `NODE_REREG_TIMEOUT` int(11) DEFAULT 0,
  `FRONTCHANNEL_LOGOUT` tinyint(1) NOT NULL DEFAULT 0,
  `CONSENT_REQUIRED` tinyint(1) NOT NULL DEFAULT 0,
  `NAME` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  `SERVICE_ACCOUNTS_ENABLED` tinyint(1) NOT NULL DEFAULT 0,
  `CLIENT_AUTHENTICATOR_TYPE` varchar(255) DEFAULT NULL,
  `ROOT_URL` varchar(255) DEFAULT NULL,
  `DESCRIPTION` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  `REGISTRATION_TOKEN` varchar(255) DEFAULT NULL,
  `STANDARD_FLOW_ENABLED` tinyint(1) NOT NULL DEFAULT 1,
  `IMPLICIT_FLOW_ENABLED` tinyint(1) NOT NULL DEFAULT 0,
  `DIRECT_ACCESS_GRANTS_ENABLED` tinyint(1) NOT NULL DEFAULT 0,
  `ALWAYS_DISPLAY_IN_CONSOLE` tinyint(1) NOT NULL DEFAULT 0,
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
('29d4fd0f-865e-46a6-bf02-2ccfdfbbba41',1,1,'security-admin-console',0,1,NULL,'/admin/master/console/',0,NULL,0,'79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','openid-connect',0,0,0,'${client_security-admin-console}',0,'client-secret','${authAdminUrl}',NULL,NULL,1,0,0,0),
('30f8905f-9059-4f77-8555-ccb582f4dab8',1,0,'master-realm',0,0,NULL,NULL,1,NULL,0,'79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',NULL,0,0,0,'master Realm',0,'client-secret',NULL,NULL,NULL,1,0,0,0),
('88d2dcba-8df2-4ff5-9b79-5a66310b054f',1,1,'admin-cli',0,1,NULL,NULL,0,NULL,0,'79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','openid-connect',0,0,0,'${client_admin-cli}',0,'client-secret',NULL,NULL,NULL,0,0,1,0),
('cd57200f-a5ba-466e-9d3a-443c2dd2befd',1,0,'account',0,1,NULL,'/realms/master/account/',0,NULL,0,'79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','openid-connect',0,0,0,'${client_account}',0,'client-secret','${authBaseUrl}',NULL,NULL,1,0,0,0),
('dd712816-efe4-4563-886b-84e9031b5d15',1,0,'broker',0,0,NULL,NULL,1,NULL,0,'79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','openid-connect',0,0,0,'${client_broker}',0,'client-secret',NULL,NULL,NULL,1,0,0,0),
('f4689207-c3db-4232-bcdd-9b47c9af379f',1,0,'account-console',0,1,NULL,'/realms/master/account/',0,NULL,0,'79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','openid-connect',0,0,0,'${client_account-console}',0,'client-secret','${authBaseUrl}',NULL,NULL,1,0,0,0);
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
('29d4fd0f-865e-46a6-bf02-2ccfdfbbba41','client.use.lightweight.access.token.enabled','true'),
('29d4fd0f-865e-46a6-bf02-2ccfdfbbba41','pkce.code.challenge.method','S256'),
('29d4fd0f-865e-46a6-bf02-2ccfdfbbba41','post.logout.redirect.uris','+'),
('88d2dcba-8df2-4ff5-9b79-5a66310b054f','client.use.lightweight.access.token.enabled','true'),
('cd57200f-a5ba-466e-9d3a-443c2dd2befd','post.logout.redirect.uris','+'),
('f4689207-c3db-4232-bcdd-9b47c9af379f','pkce.code.challenge.method','S256'),
('f4689207-c3db-4232-bcdd-9b47c9af379f','post.logout.redirect.uris','+');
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
('1eb90651-efc7-4196-95d1-1cd88eee5e9d','phone','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','OpenID Connect built-in scope: phone','openid-connect'),
('3feb2a51-493f-4f24-8b6f-8c2658a5c8bd','email','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','OpenID Connect built-in scope: email','openid-connect'),
('4e9975a4-3432-4d39-847c-44c7be4a8f91','roles','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','OpenID Connect scope for add user roles to the access token','openid-connect'),
('5d500397-f4f0-4d00-8d3e-f743a4bdd8ca','saml_organization','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','Organization Membership','saml'),
('712020ee-6bab-40c1-9ded-73ad6c15e3d4','organization','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','Additional claims about the organization a subject belongs to','openid-connect'),
('90a71231-132d-4306-b6dc-a368df31dcf9','profile','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','OpenID Connect built-in scope: profile','openid-connect'),
('93bbfa1e-c0b1-4357-89cc-cd924633c2ab','web-origins','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','OpenID Connect scope for add allowed web origins to the access token','openid-connect'),
('a55752fc-db39-413e-86a7-153956383338','address','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','OpenID Connect built-in scope: address','openid-connect'),
('acb9b5b8-afa0-469f-ad1f-1059dd95517d','microprofile-jwt','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','Microprofile - JWT built-in scope','openid-connect'),
('dc7b6a28-eb3d-41bd-8d1d-62c6715a5da5','acr','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','OpenID Connect scope for add acr (authentication context class reference) to the token','openid-connect'),
('dfaa5422-8e72-4ed9-8c5b-693b4501065b','offline_access','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','OpenID Connect built-in scope: offline_access','openid-connect'),
('e0fe28e7-cc7e-4166-a4e6-a6732e2e3c34','service_account','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','Specific scope for a client enabled for service accounts','openid-connect'),
('e9b381ee-ee08-4c57-9121-a95a271c8661','basic','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','OpenID Connect scope for add all basic claims to the token','openid-connect'),
('fbf809c6-af29-4508-a019-ed8280603aa7','role_list','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','SAML role list','saml');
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
('1eb90651-efc7-4196-95d1-1cd88eee5e9d','${phoneScopeConsentText}','consent.screen.text'),
('1eb90651-efc7-4196-95d1-1cd88eee5e9d','true','display.on.consent.screen'),
('1eb90651-efc7-4196-95d1-1cd88eee5e9d','true','include.in.token.scope'),
('3feb2a51-493f-4f24-8b6f-8c2658a5c8bd','${emailScopeConsentText}','consent.screen.text'),
('3feb2a51-493f-4f24-8b6f-8c2658a5c8bd','true','display.on.consent.screen'),
('3feb2a51-493f-4f24-8b6f-8c2658a5c8bd','true','include.in.token.scope'),
('4e9975a4-3432-4d39-847c-44c7be4a8f91','${rolesScopeConsentText}','consent.screen.text'),
('4e9975a4-3432-4d39-847c-44c7be4a8f91','true','display.on.consent.screen'),
('4e9975a4-3432-4d39-847c-44c7be4a8f91','false','include.in.token.scope'),
('5d500397-f4f0-4d00-8d3e-f743a4bdd8ca','false','display.on.consent.screen'),
('712020ee-6bab-40c1-9ded-73ad6c15e3d4','${organizationScopeConsentText}','consent.screen.text'),
('712020ee-6bab-40c1-9ded-73ad6c15e3d4','true','display.on.consent.screen'),
('712020ee-6bab-40c1-9ded-73ad6c15e3d4','true','include.in.token.scope'),
('90a71231-132d-4306-b6dc-a368df31dcf9','${profileScopeConsentText}','consent.screen.text'),
('90a71231-132d-4306-b6dc-a368df31dcf9','true','display.on.consent.screen'),
('90a71231-132d-4306-b6dc-a368df31dcf9','true','include.in.token.scope'),
('93bbfa1e-c0b1-4357-89cc-cd924633c2ab','','consent.screen.text'),
('93bbfa1e-c0b1-4357-89cc-cd924633c2ab','false','display.on.consent.screen'),
('93bbfa1e-c0b1-4357-89cc-cd924633c2ab','false','include.in.token.scope'),
('a55752fc-db39-413e-86a7-153956383338','${addressScopeConsentText}','consent.screen.text'),
('a55752fc-db39-413e-86a7-153956383338','true','display.on.consent.screen'),
('a55752fc-db39-413e-86a7-153956383338','true','include.in.token.scope'),
('acb9b5b8-afa0-469f-ad1f-1059dd95517d','false','display.on.consent.screen'),
('acb9b5b8-afa0-469f-ad1f-1059dd95517d','true','include.in.token.scope'),
('dc7b6a28-eb3d-41bd-8d1d-62c6715a5da5','false','display.on.consent.screen'),
('dc7b6a28-eb3d-41bd-8d1d-62c6715a5da5','false','include.in.token.scope'),
('dfaa5422-8e72-4ed9-8c5b-693b4501065b','${offlineAccessScopeConsentText}','consent.screen.text'),
('dfaa5422-8e72-4ed9-8c5b-693b4501065b','true','display.on.consent.screen'),
('e0fe28e7-cc7e-4166-a4e6-a6732e2e3c34','false','display.on.consent.screen'),
('e0fe28e7-cc7e-4166-a4e6-a6732e2e3c34','false','include.in.token.scope'),
('e9b381ee-ee08-4c57-9121-a95a271c8661','false','display.on.consent.screen'),
('e9b381ee-ee08-4c57-9121-a95a271c8661','false','include.in.token.scope'),
('fbf809c6-af29-4508-a019-ed8280603aa7','${samlRoleListScopeConsentText}','consent.screen.text'),
('fbf809c6-af29-4508-a019-ed8280603aa7','true','display.on.consent.screen');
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
  `DEFAULT_SCOPE` tinyint(1) NOT NULL DEFAULT 0,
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
('29d4fd0f-865e-46a6-bf02-2ccfdfbbba41','1eb90651-efc7-4196-95d1-1cd88eee5e9d',0),
('29d4fd0f-865e-46a6-bf02-2ccfdfbbba41','3feb2a51-493f-4f24-8b6f-8c2658a5c8bd',1),
('29d4fd0f-865e-46a6-bf02-2ccfdfbbba41','4e9975a4-3432-4d39-847c-44c7be4a8f91',1),
('29d4fd0f-865e-46a6-bf02-2ccfdfbbba41','712020ee-6bab-40c1-9ded-73ad6c15e3d4',0),
('29d4fd0f-865e-46a6-bf02-2ccfdfbbba41','90a71231-132d-4306-b6dc-a368df31dcf9',1),
('29d4fd0f-865e-46a6-bf02-2ccfdfbbba41','93bbfa1e-c0b1-4357-89cc-cd924633c2ab',1),
('29d4fd0f-865e-46a6-bf02-2ccfdfbbba41','a55752fc-db39-413e-86a7-153956383338',0),
('29d4fd0f-865e-46a6-bf02-2ccfdfbbba41','acb9b5b8-afa0-469f-ad1f-1059dd95517d',0),
('29d4fd0f-865e-46a6-bf02-2ccfdfbbba41','dc7b6a28-eb3d-41bd-8d1d-62c6715a5da5',1),
('29d4fd0f-865e-46a6-bf02-2ccfdfbbba41','dfaa5422-8e72-4ed9-8c5b-693b4501065b',0),
('29d4fd0f-865e-46a6-bf02-2ccfdfbbba41','e9b381ee-ee08-4c57-9121-a95a271c8661',1),
('30f8905f-9059-4f77-8555-ccb582f4dab8','1eb90651-efc7-4196-95d1-1cd88eee5e9d',0),
('30f8905f-9059-4f77-8555-ccb582f4dab8','3feb2a51-493f-4f24-8b6f-8c2658a5c8bd',1),
('30f8905f-9059-4f77-8555-ccb582f4dab8','4e9975a4-3432-4d39-847c-44c7be4a8f91',1),
('30f8905f-9059-4f77-8555-ccb582f4dab8','712020ee-6bab-40c1-9ded-73ad6c15e3d4',0),
('30f8905f-9059-4f77-8555-ccb582f4dab8','90a71231-132d-4306-b6dc-a368df31dcf9',1),
('30f8905f-9059-4f77-8555-ccb582f4dab8','93bbfa1e-c0b1-4357-89cc-cd924633c2ab',1),
('30f8905f-9059-4f77-8555-ccb582f4dab8','a55752fc-db39-413e-86a7-153956383338',0),
('30f8905f-9059-4f77-8555-ccb582f4dab8','acb9b5b8-afa0-469f-ad1f-1059dd95517d',0),
('30f8905f-9059-4f77-8555-ccb582f4dab8','dc7b6a28-eb3d-41bd-8d1d-62c6715a5da5',1),
('30f8905f-9059-4f77-8555-ccb582f4dab8','dfaa5422-8e72-4ed9-8c5b-693b4501065b',0),
('30f8905f-9059-4f77-8555-ccb582f4dab8','e9b381ee-ee08-4c57-9121-a95a271c8661',1),
('88d2dcba-8df2-4ff5-9b79-5a66310b054f','1eb90651-efc7-4196-95d1-1cd88eee5e9d',0),
('88d2dcba-8df2-4ff5-9b79-5a66310b054f','3feb2a51-493f-4f24-8b6f-8c2658a5c8bd',1),
('88d2dcba-8df2-4ff5-9b79-5a66310b054f','4e9975a4-3432-4d39-847c-44c7be4a8f91',1),
('88d2dcba-8df2-4ff5-9b79-5a66310b054f','712020ee-6bab-40c1-9ded-73ad6c15e3d4',0),
('88d2dcba-8df2-4ff5-9b79-5a66310b054f','90a71231-132d-4306-b6dc-a368df31dcf9',1),
('88d2dcba-8df2-4ff5-9b79-5a66310b054f','93bbfa1e-c0b1-4357-89cc-cd924633c2ab',1),
('88d2dcba-8df2-4ff5-9b79-5a66310b054f','a55752fc-db39-413e-86a7-153956383338',0),
('88d2dcba-8df2-4ff5-9b79-5a66310b054f','acb9b5b8-afa0-469f-ad1f-1059dd95517d',0),
('88d2dcba-8df2-4ff5-9b79-5a66310b054f','dc7b6a28-eb3d-41bd-8d1d-62c6715a5da5',1),
('88d2dcba-8df2-4ff5-9b79-5a66310b054f','dfaa5422-8e72-4ed9-8c5b-693b4501065b',0),
('88d2dcba-8df2-4ff5-9b79-5a66310b054f','e9b381ee-ee08-4c57-9121-a95a271c8661',1),
('cd57200f-a5ba-466e-9d3a-443c2dd2befd','1eb90651-efc7-4196-95d1-1cd88eee5e9d',0),
('cd57200f-a5ba-466e-9d3a-443c2dd2befd','3feb2a51-493f-4f24-8b6f-8c2658a5c8bd',1),
('cd57200f-a5ba-466e-9d3a-443c2dd2befd','4e9975a4-3432-4d39-847c-44c7be4a8f91',1),
('cd57200f-a5ba-466e-9d3a-443c2dd2befd','712020ee-6bab-40c1-9ded-73ad6c15e3d4',0),
('cd57200f-a5ba-466e-9d3a-443c2dd2befd','90a71231-132d-4306-b6dc-a368df31dcf9',1),
('cd57200f-a5ba-466e-9d3a-443c2dd2befd','93bbfa1e-c0b1-4357-89cc-cd924633c2ab',1),
('cd57200f-a5ba-466e-9d3a-443c2dd2befd','a55752fc-db39-413e-86a7-153956383338',0),
('cd57200f-a5ba-466e-9d3a-443c2dd2befd','acb9b5b8-afa0-469f-ad1f-1059dd95517d',0),
('cd57200f-a5ba-466e-9d3a-443c2dd2befd','dc7b6a28-eb3d-41bd-8d1d-62c6715a5da5',1),
('cd57200f-a5ba-466e-9d3a-443c2dd2befd','dfaa5422-8e72-4ed9-8c5b-693b4501065b',0),
('cd57200f-a5ba-466e-9d3a-443c2dd2befd','e9b381ee-ee08-4c57-9121-a95a271c8661',1),
('dd712816-efe4-4563-886b-84e9031b5d15','1eb90651-efc7-4196-95d1-1cd88eee5e9d',0),
('dd712816-efe4-4563-886b-84e9031b5d15','3feb2a51-493f-4f24-8b6f-8c2658a5c8bd',1),
('dd712816-efe4-4563-886b-84e9031b5d15','4e9975a4-3432-4d39-847c-44c7be4a8f91',1),
('dd712816-efe4-4563-886b-84e9031b5d15','712020ee-6bab-40c1-9ded-73ad6c15e3d4',0),
('dd712816-efe4-4563-886b-84e9031b5d15','90a71231-132d-4306-b6dc-a368df31dcf9',1),
('dd712816-efe4-4563-886b-84e9031b5d15','93bbfa1e-c0b1-4357-89cc-cd924633c2ab',1),
('dd712816-efe4-4563-886b-84e9031b5d15','a55752fc-db39-413e-86a7-153956383338',0),
('dd712816-efe4-4563-886b-84e9031b5d15','acb9b5b8-afa0-469f-ad1f-1059dd95517d',0),
('dd712816-efe4-4563-886b-84e9031b5d15','dc7b6a28-eb3d-41bd-8d1d-62c6715a5da5',1),
('dd712816-efe4-4563-886b-84e9031b5d15','dfaa5422-8e72-4ed9-8c5b-693b4501065b',0),
('dd712816-efe4-4563-886b-84e9031b5d15','e9b381ee-ee08-4c57-9121-a95a271c8661',1),
('f4689207-c3db-4232-bcdd-9b47c9af379f','1eb90651-efc7-4196-95d1-1cd88eee5e9d',0),
('f4689207-c3db-4232-bcdd-9b47c9af379f','3feb2a51-493f-4f24-8b6f-8c2658a5c8bd',1),
('f4689207-c3db-4232-bcdd-9b47c9af379f','4e9975a4-3432-4d39-847c-44c7be4a8f91',1),
('f4689207-c3db-4232-bcdd-9b47c9af379f','712020ee-6bab-40c1-9ded-73ad6c15e3d4',0),
('f4689207-c3db-4232-bcdd-9b47c9af379f','90a71231-132d-4306-b6dc-a368df31dcf9',1),
('f4689207-c3db-4232-bcdd-9b47c9af379f','93bbfa1e-c0b1-4357-89cc-cd924633c2ab',1),
('f4689207-c3db-4232-bcdd-9b47c9af379f','a55752fc-db39-413e-86a7-153956383338',0),
('f4689207-c3db-4232-bcdd-9b47c9af379f','acb9b5b8-afa0-469f-ad1f-1059dd95517d',0),
('f4689207-c3db-4232-bcdd-9b47c9af379f','dc7b6a28-eb3d-41bd-8d1d-62c6715a5da5',1),
('f4689207-c3db-4232-bcdd-9b47c9af379f','dfaa5422-8e72-4ed9-8c5b-693b4501065b',0),
('f4689207-c3db-4232-bcdd-9b47c9af379f','e9b381ee-ee08-4c57-9121-a95a271c8661',1);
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
('dfaa5422-8e72-4ed9-8c5b-693b4501065b','de75f7ba-2f06-4848-9ad9-546ecb6d429d');
/*!40000 ALTER TABLE `CLIENT_SCOPE_ROLE_MAPPING` ENABLE KEYS */;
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
('02b58fd3-f9d6-4498-983d-6c172e256974','aes-generated','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','aes-generated','org.keycloak.keys.KeyProvider','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',NULL),
('34ec26aa-e0db-419a-947d-c90acf3d8ba0','rsa-enc-generated','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','rsa-enc-generated','org.keycloak.keys.KeyProvider','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',NULL),
('423e4ce6-3bc4-4f90-8b00-dc748b8ad003','Trusted Hosts','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','trusted-hosts','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','anonymous'),
('4ed139ac-0a5f-4744-8315-3f058ce414db','Allowed Protocol Mapper Types','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','allowed-protocol-mappers','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','authenticated'),
('7fd4f38c-6aed-4632-8c7e-daf84f2d6931','hmac-generated-hs512','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','hmac-generated','org.keycloak.keys.KeyProvider','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',NULL),
('8ddb2205-ab9a-4608-a8c1-a8aa4b96467a','Max Clients Limit','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','max-clients','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','anonymous'),
('ac7161d3-4a63-4e7f-b515-160d4a99ccaa','Allowed Client Scopes','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','allowed-client-templates','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','authenticated'),
('b745c268-3c87-4f09-8c9a-e4c9b873e45e','rsa-generated','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','rsa-generated','org.keycloak.keys.KeyProvider','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',NULL),
('c1265419-a9c0-4354-b960-4a5824c015c1','Allowed Protocol Mapper Types','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','allowed-protocol-mappers','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','anonymous'),
('cbc64657-7b62-4f9d-996b-4181b216290f','Consent Required','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','consent-required','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','anonymous'),
('ce14c882-3b6d-4643-b356-3d221482ae76','Allowed Client Scopes','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','allowed-client-templates','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','anonymous'),
('e1c4400d-40b6-4f8d-b52b-56a075a4d520','Full Scope Disabled','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','scope','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','anonymous'),
('f64e2747-d77d-4fd7-b11c-c3bb72fbc3b7',NULL,'79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','declarative-user-profile','org.keycloak.userprofile.UserProfileProvider','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',NULL);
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
('06a4811a-e59f-4b90-8e48-6833bdac53bf','b745c268-3c87-4f09-8c9a-e4c9b873e45e','privateKey','MIIEowIBAAKCAQEAlbbVWyp6BLMBZ59XXVMU5XDbLhS+2tg0ztvSq++zEqZAVxgjBVDTxEHr34nbGI/2Q8bos0GSqzZvWs1eXXb8Tie+4n4ZMLhbb8DVOIypwQKTioM0p4Xq3cNlWMawcRt4tWhnSYEtW9YGiq5c//cmOLWI796ODtnj6DFX3y6pIEEj10uMD7dFlSb4RbmXazWbPMxfzg1RQ2iGUP7UQsO7ua8IQesPlzQFtm6Hkuql3SV3IJJTKr4QOYgj69KNHv413BfkNVGRcc9U5un6FF73UfgwGnISxOqDOPLTPxvM5DVVJU6GrJaqloTayzkZydIHERtokVxfhL3BU9Z6TiZQrwIDAQABAoIBAACIDG8bxn3VmNWWsdjJmM17sszuzV+5rgWU3f9lVoTBbccKGHCjY/6A/QmhdqTRlgE0IdMmKZ8Hmioin5TbWnOP2ALNQ/haZP8+GkOoq3CAOnoHfEr/8Pfx1BK5PL3UOZcDQwtTerK9ZJIwLkMPEf01XNmICYfIgsRS3w/Mkfd7+ZeMAL4sYLAJuO84LCViVTRhBcoXMGoEBP8yNvsbNcnsiw+zZJAN7krT1jXpEIIjzJ7VkBgUYzq8eeIAYmV5oLI3wk1p1Unk2WekYiIlbma/Qy89gvH15KPOAqhHYy4/NeJpxQyRpMh+w46iX7z1jJejLSz4G0GQ3ep8Y+cnuJECgYEAzYI+rJ31CLDGs3N1m4ag+2l89E3M6be3j5Ko9w4MRU/P62LkETVeJSoYa7Bi4hnccxSGl3uC2oLv2xBXISJakwaGDy00Bjot9j9RlIHfla2dk0KtETW5DLkXSCzcu8IHjMkI2XYm5zbYSxEp582iJ92ACvUjzwsAfFe7dWC2D3kCgYEAun9P+vYT7DQOXf7D7pNSc2zR/FVCJmUZZAyIfTcbhF8aJughnUCUXsNqeZl/zQqst+uhq6vmb8y6N4Z0ez9Wt7ZbVrFVF99YHMnXd+Wb4+WMm31EwIPEQoLxiyc0jq9NwCvVbJ1qLHZH9u3a9xh7ZQxyJ7qfW1CwImIbyrRuD2cCgYA3Ri/LR9TvGHTpMUXRpf1Igc/s+bwCpLpHcH/nqyybu+LFgdyr0DnZLyBQXqnJ/ICxpzSoK70/PnZ66kM1E0NfRiLqlBLpFd7k25T6p4/Wd1Lpl8Zq2ZNDG8lqTT61dXOIZ03tB31hNPwp/JzTzxgtNsNIrzSJbIEd8I7n/DIbqQKBgH0iy8Gyt+93hmRfe4xrYZl9XPCZLIeisoTFPBf4kAgj3+JXQ6bGHEfxi1IIQw6LqRTHkHUmJLrDffefyiygdUlTnLnwxw37mJ3IeUFD2XPzJIN4bFdYkqmmPviF1+gdjGfzgYMdpI4s12DCfHfr/2/wB/DMcfzNiUGo3skGhArlAoGBAIfmT9G1qnSgSV3OAaZ1YWZBKVd0dTk+XLpEb22LMCR3WKeKWSmyDp5GkXZ2EOLWQigviyM3k9rn+t9WQZ5BsKUTSklAt+zhDkZJ/BqF/mHK/Ka8v9z2YiyMXUYEWFttqV8drYdOohjoTJkvKZsXSuIWaZYSLDRLYzHyONPtLprV'),
('0acd3d45-2d13-4783-9e76-35eac18b6e41','c1265419-a9c0-4354-b960-4a5824c015c1','allowed-protocol-mapper-types','oidc-usermodel-property-mapper'),
('0ce7c086-67cc-48cf-8f5b-4f6c782596fb','4ed139ac-0a5f-4744-8315-3f058ce414db','allowed-protocol-mapper-types','saml-role-list-mapper'),
('0fc11862-3800-4f01-9a7c-e9a964ce5bd5','34ec26aa-e0db-419a-947d-c90acf3d8ba0','keyUse','ENC'),
('10cac420-9b0b-44c5-807a-983fa0bea5da','34ec26aa-e0db-419a-947d-c90acf3d8ba0','certificate','MIICmzCCAYMCBgGh84I/EzANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTE5MTExMTAxWhcNMzYxMTE5MTExMjQxWjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDLkkGWcPOKplzkdKiWsqiBjgup1t4tmXb76vXCs6wSwAAO6vqkLpYAco1RuVJylLsIvnnVnUPnGRKq5MFeM9uBJnr5XFMFLns6nhkedgWpcg30nYaFBp0pLk744YcvU8tUQ9AKmDOCJG2VPyvy5O0+OvWBEHkKxy3O7qix7BinaAJ0v3y3vLu8j33SUWFldapSTCJio3ePpH5vgfoG6akN4LQ4ezoiGXrL+3qOYsXsvSqXRe97OgQjhhbtPp4r2LlcaUZHA0Oz5BUwyuUeyi+vrSW/VBcvcC+Hfo+0Pds8cgcCj0vV0bOIYjmJX5AHLrTKo5aaagEMEhRKFEMQ/FavAgMBAAEwDQYJKoZIhvcNAQELBQADggEBALS+Xg2NtJg/V9TQyHIJrLFyUC4YJxMLPk8P+XJuDUo6rcLJg8iVwIKU1ZruA9h9180e6HCUTSNsGgoS/quub3H5WTBy2xPpjyQVDqT3kskDY09RY1nuLuqPA/evDsi2QYnHNQ4R6/sV8UxT++COKbSufUT41UIiVXgDkcOnkIFmFKduIBf4QKIfUYgJVi0zZ5nJ1f/AlouSIZ4QvsY/tz59c7sBXpR0znFzXiHh2nPi7bofoKwWGxIleZcD5RJCv9qZIkhfhBoPuQUXJY8IlrMAf4JAxadjF+En/eol+wQVosi8Y2j+yUvoLEgLV69KATkEj/Gf0HvWamBY265H/6k='),
('153f3cc1-700d-45b0-a377-61d3dbec1faa','c1265419-a9c0-4354-b960-4a5824c015c1','allowed-protocol-mapper-types','saml-user-attribute-mapper'),
('19fab55f-4763-4951-94bc-abbe3a99fda7','b745c268-3c87-4f09-8c9a-e4c9b873e45e','priority','100'),
('1a0e464c-632a-4188-b87d-95d17d6dc7db','4ed139ac-0a5f-4744-8315-3f058ce414db','allowed-protocol-mapper-types','saml-user-attribute-mapper'),
('1c607d3f-4d42-45eb-83c2-395f6c1986c7','4ed139ac-0a5f-4744-8315-3f058ce414db','allowed-protocol-mapper-types','oidc-full-name-mapper'),
('1e66eed9-5c09-49b2-a882-5b6a868e1900','7fd4f38c-6aed-4632-8c7e-daf84f2d6931','priority','100'),
('205d8cf8-6172-42f8-a1dc-e5bcf436a4e7','4ed139ac-0a5f-4744-8315-3f058ce414db','allowed-protocol-mapper-types','oidc-usermodel-attribute-mapper'),
('5388ccd4-56dd-4128-8aa6-a1bfea7b488e','b745c268-3c87-4f09-8c9a-e4c9b873e45e','certificate','MIICmzCCAYMCBgGh84I+yTANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTE5MTExMTAxWhcNMzYxMTE5MTExMjQxWjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCVttVbKnoEswFnn1ddUxTlcNsuFL7a2DTO29Kr77MSpkBXGCMFUNPEQevfidsYj/ZDxuizQZKrNm9azV5ddvxOJ77ifhkwuFtvwNU4jKnBApOKgzSnherdw2VYxrBxG3i1aGdJgS1b1gaKrlz/9yY4tYjv3o4O2ePoMVffLqkgQSPXS4wPt0WVJvhFuZdrNZs8zF/ODVFDaIZQ/tRCw7u5rwhB6w+XNAW2boeS6qXdJXcgklMqvhA5iCPr0o0e/jXcF+Q1UZFxz1Tm6foUXvdR+DAachLE6oM48tM/G8zkNVUlToaslqqWhNrLORnJ0gcRG2iRXF+EvcFT1npOJlCvAgMBAAEwDQYJKoZIhvcNAQELBQADggEBADOqOXs0Hc9PqQTl5zfDzH45Uuxq3yLig3CkWVWNOrbpI0dakpJOszLrFoShb+LJD26QfKylP8SwCug877xOtE7hPBhh2OaI6Hnp4MnyDMgdKvVOKaNmiPbTcw73jEaaMiBfkkCscx6ELWl7aN99VZcSR8xQqj5DlZUJz3Y6HexNk45+ugeOW/3Y3G380XMfxiA8L1HNREd2blEVtDpxpV3pWDBtgQUvM8pkCnReYYAlZM/H+eInDHBjtN+Rq43in/1uCgjZA9LxIS1ELkqjh8X1fDS9ZFKP41B3pNnvQlLFAL/MK5I9xfIIuCcz6lIvVw7fgXT9UFTSlN+0Tf5UQAs='),
('5399b6a2-586a-48bd-9646-4cf418dd67d8','423e4ce6-3bc4-4f90-8b00-dc748b8ad003','host-sending-registration-request-must-match','true'),
('57919647-9558-4d1f-a4fa-9085143bc46e','02b58fd3-f9d6-4498-983d-6c172e256974','kid','ffa49722-6039-46de-91c2-a2252afcdc6e'),
('680427fa-5a05-4d6c-86a8-4d5226b97534','02b58fd3-f9d6-4498-983d-6c172e256974','priority','100'),
('6bebafe4-0c85-4609-b2cf-26bb7e5cd4a7','8ddb2205-ab9a-4608-a8c1-a8aa4b96467a','max-clients','200'),
('6c3b739e-db68-4b6b-ae9b-ea68e4611704','ce14c882-3b6d-4643-b356-3d221482ae76','allow-default-scopes','true'),
('76e7e7bb-930b-4261-8f2d-e20a99bf364f','02b58fd3-f9d6-4498-983d-6c172e256974','secret','EbQ7FCTrkNHPvG0ZmCPsHg'),
('7ce1c4fc-9ff7-4ca7-8b79-69702ef52cd8','c1265419-a9c0-4354-b960-4a5824c015c1','allowed-protocol-mapper-types','oidc-address-mapper'),
('7fb5a192-32db-4186-8363-28232968b032','423e4ce6-3bc4-4f90-8b00-dc748b8ad003','client-uris-must-match','true'),
('9115f69e-ded8-4030-89e1-b70e1176fd4d','c1265419-a9c0-4354-b960-4a5824c015c1','allowed-protocol-mapper-types','oidc-full-name-mapper'),
('93918dab-5bb1-4b90-88a0-49a1ef3903df','34ec26aa-e0db-419a-947d-c90acf3d8ba0','algorithm','RSA-OAEP'),
('96531716-60ff-4760-b868-eef0a53dd4c3','4ed139ac-0a5f-4744-8315-3f058ce414db','allowed-protocol-mapper-types','oidc-usermodel-property-mapper'),
('988e2e17-d581-4a6f-bab0-cc12b928002b','4ed139ac-0a5f-4744-8315-3f058ce414db','allowed-protocol-mapper-types','saml-user-property-mapper'),
('9f8e295b-0512-4dda-94b1-4784b2fa70e1','4ed139ac-0a5f-4744-8315-3f058ce414db','allowed-protocol-mapper-types','oidc-address-mapper'),
('afd048c9-ed50-49ac-9c58-950607340659','c1265419-a9c0-4354-b960-4a5824c015c1','allowed-protocol-mapper-types','saml-role-list-mapper'),
('b7b527d0-bec4-450b-b6fb-ee3507d30153','c1265419-a9c0-4354-b960-4a5824c015c1','allowed-protocol-mapper-types','oidc-sha256-pairwise-sub-mapper'),
('ba1515f3-4b3d-4fc0-a24e-f171101f3f9d','c1265419-a9c0-4354-b960-4a5824c015c1','allowed-protocol-mapper-types','oidc-usermodel-attribute-mapper'),
('beee33d5-a1e6-4575-b5d5-a0b0105bb832','c1265419-a9c0-4354-b960-4a5824c015c1','allowed-protocol-mapper-types','saml-user-property-mapper'),
('c346907e-542e-4f04-aa1a-c5b3b30ebe7c','ac7161d3-4a63-4e7f-b515-160d4a99ccaa','allow-default-scopes','true'),
('c789baf1-ae50-43f8-9d7e-d1e0086a475b','34ec26aa-e0db-419a-947d-c90acf3d8ba0','privateKey','MIIEpAIBAAKCAQEAy5JBlnDziqZc5HSolrKogY4LqdbeLZl2++r1wrOsEsAADur6pC6WAHKNUblScpS7CL551Z1D5xkSquTBXjPbgSZ6+VxTBS57Op4ZHnYFqXIN9J2GhQadKS5O+OGHL1PLVEPQCpgzgiRtlT8r8uTtPjr1gRB5Csctzu6osewYp2gCdL98t7y7vI990lFhZXWqUkwiYqN3j6R+b4H6BumpDeC0OHs6Ihl6y/t6jmLF7L0ql0XvezoEI4YW7T6eK9i5XGlGRwNDs+QVMMrlHsovr60lv1QXL3Avh36PtD3bPHIHAo9L1dGziGI5iV+QBy60yqOWmmoBDBIUShRDEPxWrwIDAQABAoIBAD5bzYqTjA73WjJDSBdtn++bvxfmMYX/YjLWLTVYy4es1/e55FBh0uJNNNwJbGecBtUtX+3fMFs803qU+2TrdryPuJDlRqsqK2Zv4prxpVdcEElT7c6XEZJ5VIipsTr+rKTh5vsv12tw1D6pLMHJfaEX93dzP9jc3bvrYLKr83tn9MrnrzUA+cNH64fRuOBUR5r/PjacMCQkb+K13A6HCAYP5xT+zg3dgRHwmUghZDMeq/7Fos+axCp4R+Xh+Xphy2d8uU6MOH8VxzxfF2LShc0hCk0MMUXd9DtbWCdaE3Xx8R6cP1D2bK9x3tZ82bwPoYyOT/vDimqgUugHupgowYUCgYEA/yD/jxkEyHyXlli6ILBeS8xZ8wCUZ1OJstAS9yzK0a5bvFNQkIeRjmRdGIsF+4Hmx3pKLEz4qzZj95e/PLcfmcY7A6jf1VxHtaHJ4qIlHindFEC4ezWySeSPEAqzJNpZCHDxKMrOn7etXAO+lLSxkt6nOPBVt6caWOsK/Be76G0CgYEAzEQxV4JRXUwmg8CaTEdvoC3VJXusFi3ni5mlxUZU5vRnmvegXI+j3rdiw9yTUd+0GjFB2hr/vE+xb5Xydi33SPnAgfCkgTrvTQjc6YucOtY4vi3c9wEDikCudSo8sUuAqOuXFgbtqKTW4jkNL1AMbHxnA/xmCV18VOy1K7YqggsCgYEArZqTq5jXo2D8eWbIyIOatrNIJc2oLiMvGMjzjtQg8stVSvHaaW6GgkETBCddm8XJ9sTlAf4iW8a4AXt1uufVDftQnu3j2bhgZ1y/FoNFBKBx+l0L63MfbZ6kJsNRIWuel9rajupp7U68HVfC8EeAabMuUNVhToXbrNPLdrzjtYUCgYBulAP6EYwma5D2BhABdzKQjf8zGW4hW5xbUEQTNW3E0U488AyZzxCxAqmuyfveeLGw9DVn8vG6aZHujEgDfgK+OKXkMfd8FgFxvHiK3Y8nssxo978E4EGgWD+ZIdJVUEBIMbFKtVl20DWbpbLjh/wRxo6l877xFvC1sKarESSV3QKBgQDtXrNdLhdoqDt6mwNHET4G6meQodBfdMOLTeVCAUOp/GQKKO6cPheXPXWWWO56Y8jWzxOyMyrYiqAsnl692O1vx8f4PNJi7lo17VJgRbksoy3RYvlQZNPQ6IJRrLELklhbd30MGe+Hip6kI4MhCcxQFb/rU0guQj8kIXmSRiqG5A=='),
('c96a80ca-dbf8-46f0-9db1-5d6c091c1644','7fd4f38c-6aed-4632-8c7e-daf84f2d6931','algorithm','HS512'),
('d18c596e-a4a5-48ba-88d5-78a05aa11a62','7fd4f38c-6aed-4632-8c7e-daf84f2d6931','kid','9ef63035-2ed2-46f9-a67c-a285a5167405'),
('d28ae2dc-fcc2-4dd6-9ff5-065205495d53','7fd4f38c-6aed-4632-8c7e-daf84f2d6931','secret','n98jbKKeZUOt_YHcLIpyF8RER2wnZSLr9G9BBL7tp0iXMACZSIiT8PKIyIGfZE7VvaEUjDJHD28lkUZVF9UgiYXzPRbvInC4DGnn9E9_NNlOScEQBcadOJT1xFSgcvcvysW5DpLYVV7ou5vNic8ECURgP7nAPzu9-KmlDBCpy3A'),
('e912cb09-7016-450b-a3d2-7cdc87aac156','b745c268-3c87-4f09-8c9a-e4c9b873e45e','keyUse','SIG'),
('ecb419d6-a209-4f10-92d7-57cc208fd7a3','4ed139ac-0a5f-4744-8315-3f058ce414db','allowed-protocol-mapper-types','oidc-sha256-pairwise-sub-mapper'),
('f2a9c9f6-55a4-4a25-b4bf-3f8f9b5dd856','f64e2747-d77d-4fd7-b11c-c3bb72fbc3b7','kc.user.profile.config','{\"attributes\":[{\"name\":\"username\",\"displayName\":\"${username}\",\"validations\":{\"length\":{\"min\":3,\"max\":255},\"username-prohibited-characters\":{},\"up-username-not-idn-homograph\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"email\",\"displayName\":\"${email}\",\"validations\":{\"email\":{},\"length\":{\"max\":255}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"firstName\",\"displayName\":\"${firstName}\",\"validations\":{\"length\":{\"max\":255},\"person-name-prohibited-characters\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"lastName\",\"displayName\":\"${lastName}\",\"validations\":{\"length\":{\"max\":255},\"person-name-prohibited-characters\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false}],\"groups\":[{\"name\":\"user-metadata\",\"displayHeader\":\"User metadata\",\"displayDescription\":\"Attributes, which refer to user metadata\"}]}'),
('f9c319f3-4a36-4eb8-9f5b-9862dfff0b83','34ec26aa-e0db-419a-947d-c90acf3d8ba0','priority','100');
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
('43108f49-80af-48e4-bce3-d15a9ac4d491','0013f1e4-dec8-45da-912f-af3f1498a4f3'),
('4ec7cbef-72bf-41b7-b33d-bc2b833e628e','441c577f-a656-4824-aee6-22e50f9b0e66'),
('60a52189-992c-47c7-9686-311294f49faa','4d02a59d-85d5-4c74-be7e-2e00b179aa37'),
('801d6896-c0e6-460a-9b08-e8eb63d28725','0739be05-f4b5-4d6c-b246-9d42556732df'),
('801d6896-c0e6-460a-9b08-e8eb63d28725','2f42488f-edad-4df9-a871-d7a867e74826'),
('801d6896-c0e6-460a-9b08-e8eb63d28725','4487b86a-b1f3-438b-a337-0bd38cc559e5'),
('801d6896-c0e6-460a-9b08-e8eb63d28725','4d02a59d-85d5-4c74-be7e-2e00b179aa37'),
('801d6896-c0e6-460a-9b08-e8eb63d28725','5c98ea92-ad7c-43dd-8118-b3021c1002e4'),
('801d6896-c0e6-460a-9b08-e8eb63d28725','60a52189-992c-47c7-9686-311294f49faa'),
('801d6896-c0e6-460a-9b08-e8eb63d28725','6280f2a3-a881-4291-8eaf-16246ab6b7f1'),
('801d6896-c0e6-460a-9b08-e8eb63d28725','7d5036c6-c1a2-42e5-a8fd-c202884bb4e8'),
('801d6896-c0e6-460a-9b08-e8eb63d28725','89844c93-1c2a-42a6-930d-906b522f85a9'),
('801d6896-c0e6-460a-9b08-e8eb63d28725','a428f597-88c5-43b8-8790-2cbcf16ab390'),
('801d6896-c0e6-460a-9b08-e8eb63d28725','a6914a02-8f1d-4c2d-99a5-9292f6c8e13d'),
('801d6896-c0e6-460a-9b08-e8eb63d28725','c301d85f-39c6-4f01-86b5-be2eeabbb4b6'),
('801d6896-c0e6-460a-9b08-e8eb63d28725','c4e98e79-a25c-47b0-8c2c-8d41da53f2b6'),
('801d6896-c0e6-460a-9b08-e8eb63d28725','ce6fd76b-6d93-4378-a5d0-a30702ca9ee2'),
('801d6896-c0e6-460a-9b08-e8eb63d28725','e1ca0a17-5ac5-4d9e-aac1-daddb97a2a82'),
('801d6896-c0e6-460a-9b08-e8eb63d28725','e2c5e4ac-0c75-43a0-8ed4-b2445b0a8adf'),
('801d6896-c0e6-460a-9b08-e8eb63d28725','eecd4dca-3fdd-4807-bce2-ded00825d24e'),
('801d6896-c0e6-460a-9b08-e8eb63d28725','f7943b89-4bc9-4090-88b7-aec2a1e23b3a'),
('801d6896-c0e6-460a-9b08-e8eb63d28725','f9655e39-fa85-4446-a8e5-9291aae2f129'),
('bbd589e4-a735-4404-bf3a-2c63450ddaa2','43108f49-80af-48e4-bce3-d15a9ac4d491'),
('bbd589e4-a735-4404-bf3a-2c63450ddaa2','b4dd0d2a-082a-4353-bfa4-99eb6c521f52'),
('bbd589e4-a735-4404-bf3a-2c63450ddaa2','de75f7ba-2f06-4848-9ad9-546ecb6d429d'),
('bbd589e4-a735-4404-bf3a-2c63450ddaa2','e9d18d2c-44c9-468e-a340-62e54253b173'),
('f7943b89-4bc9-4090-88b7-aec2a1e23b3a','a6914a02-8f1d-4c2d-99a5-9292f6c8e13d'),
('f7943b89-4bc9-4090-88b7-aec2a1e23b3a','e2c5e4ac-0c75-43a0-8ed4-b2445b0a8adf');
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
  `VERSION` int(11) DEFAULT 0,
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
('1.0.0.Final-KEYCLOAK-5461','sthorger@redhat.com','META-INF/jpa-changelog-1.0.0.Final.xml','2026-11-19 11:12:29',1,'EXECUTED','9:6f1016664e21e16d26517a4418f5e3df','createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.0.0.Final-KEYCLOAK-5461','sthorger@redhat.com','META-INF/db2-jpa-changelog-1.0.0.Final.xml','2026-11-19 11:12:29',2,'MARK_RAN','9:828775b1596a07d1200ba1d49e5e3941','createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.1.0.Beta1','sthorger@redhat.com','META-INF/jpa-changelog-1.1.0.Beta1.xml','2026-11-19 11:12:30',3,'EXECUTED','9:5f090e44a7d595883c1fb61f4b41fd38','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=CLIENT_ATTRIBUTES; createTable tableName=CLIENT_SESSION_NOTE; createTable tableName=APP_NODE_REGISTRATIONS; addColumn table...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.1.0.Final','sthorger@redhat.com','META-INF/jpa-changelog-1.1.0.Final.xml','2026-11-19 11:12:30',4,'EXECUTED','9:c07e577387a3d2c04d1adc9aaad8730e','renameColumn newColumnName=EVENT_TIME, oldColumnName=TIME, tableName=EVENT_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.2.0.Beta1','psilva@redhat.com','META-INF/jpa-changelog-1.2.0.Beta1.xml','2026-11-19 11:12:30',5,'EXECUTED','9:b68ce996c655922dbcd2fe6b6ae72686','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.2.0.Beta1','psilva@redhat.com','META-INF/db2-jpa-changelog-1.2.0.Beta1.xml','2026-11-19 11:12:30',6,'MARK_RAN','9:543b5c9989f024fe35c6f6c5a97de88e','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.2.0.RC1','bburke@redhat.com','META-INF/jpa-changelog-1.2.0.CR1.xml','2026-11-19 11:12:30',7,'EXECUTED','9:765afebbe21cf5bbca048e632df38336','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.2.0.RC1','bburke@redhat.com','META-INF/db2-jpa-changelog-1.2.0.CR1.xml','2026-11-19 11:12:30',8,'MARK_RAN','9:db4a145ba11a6fdaefb397f6dbf829a1','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.2.0.Final','keycloak','META-INF/jpa-changelog-1.2.0.Final.xml','2026-11-19 11:12:30',9,'EXECUTED','9:9d05c7be10cdb873f8bcb41bc3a8ab23','update tableName=CLIENT; update tableName=CLIENT; update tableName=CLIENT','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.3.0','bburke@redhat.com','META-INF/jpa-changelog-1.3.0.xml','2026-11-19 11:12:31',10,'EXECUTED','9:18593702353128d53111f9b1ff0b82b8','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=ADMI...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.4.0','bburke@redhat.com','META-INF/jpa-changelog-1.4.0.xml','2026-11-19 11:12:31',11,'EXECUTED','9:6122efe5f090e41a85c0f1c9e52cbb62','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.4.0','bburke@redhat.com','META-INF/db2-jpa-changelog-1.4.0.xml','2026-11-19 11:12:31',12,'MARK_RAN','9:e1ff28bf7568451453f844c5d54bb0b5','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.5.0','bburke@redhat.com','META-INF/jpa-changelog-1.5.0.xml','2026-11-19 11:12:31',13,'EXECUTED','9:7af32cd8957fbc069f796b61217483fd','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.6.1_from15','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 11:12:31',14,'EXECUTED','9:6005e15e84714cd83226bf7879f54190','addColumn tableName=REALM; addColumn tableName=KEYCLOAK_ROLE; addColumn tableName=CLIENT; createTable tableName=OFFLINE_USER_SESSION; createTable tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_US_SES_PK2, tableName=...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.6.1_from16-pre','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 11:12:31',15,'MARK_RAN','9:bf656f5a2b055d07f314431cae76f06c','delete tableName=OFFLINE_CLIENT_SESSION; delete tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.6.1_from16','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 11:12:31',16,'MARK_RAN','9:f8dadc9284440469dcf71e25ca6ab99b','dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_US_SES_PK, tableName=OFFLINE_USER_SESSION; dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_CL_SES_PK, tableName=OFFLINE_CLIENT_SESSION; addColumn tableName=OFFLINE_USER_SESSION; update tableName=OF...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.6.1','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 11:12:31',17,'EXECUTED','9:d41d8cd98f00b204e9800998ecf8427e','empty','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.7.0','bburke@redhat.com','META-INF/jpa-changelog-1.7.0.xml','2026-11-19 11:12:31',18,'EXECUTED','9:3368ff0be4c2855ee2dd9ca813b38d8e','createTable tableName=KEYCLOAK_GROUP; createTable tableName=GROUP_ROLE_MAPPING; createTable tableName=GROUP_ATTRIBUTE; createTable tableName=USER_GROUP_MEMBERSHIP; createTable tableName=REALM_DEFAULT_GROUPS; addColumn tableName=IDENTITY_PROVIDER; ...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.8.0','mposolda@redhat.com','META-INF/jpa-changelog-1.8.0.xml','2026-11-19 11:12:32',19,'EXECUTED','9:8ac2fb5dd030b24c0570a763ed75ed20','addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.8.0-2','keycloak','META-INF/jpa-changelog-1.8.0.xml','2026-11-19 11:12:32',20,'EXECUTED','9:f91ddca9b19743db60e3057679810e6c','dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.8.0','mposolda@redhat.com','META-INF/db2-jpa-changelog-1.8.0.xml','2026-11-19 11:12:32',21,'MARK_RAN','9:831e82914316dc8a57dc09d755f23c51','addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.8.0-2','keycloak','META-INF/db2-jpa-changelog-1.8.0.xml','2026-11-19 11:12:32',22,'MARK_RAN','9:f91ddca9b19743db60e3057679810e6c','dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.9.0','mposolda@redhat.com','META-INF/jpa-changelog-1.9.0.xml','2026-11-19 11:12:32',23,'EXECUTED','9:bc3d0f9e823a69dc21e23e94c7a94bb1','update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=REALM; update tableName=REALM; customChange; dr...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.9.1','keycloak','META-INF/jpa-changelog-1.9.1.xml','2026-11-19 11:12:32',24,'EXECUTED','9:c9999da42f543575ab790e76439a2679','modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=PUBLIC_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.9.1','keycloak','META-INF/db2-jpa-changelog-1.9.1.xml','2026-11-19 11:12:32',25,'MARK_RAN','9:0d6c65c6f58732d81569e77b10ba301d','modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('1.9.2','keycloak','META-INF/jpa-changelog-1.9.2.xml','2026-11-19 11:12:32',26,'EXECUTED','9:fc576660fc016ae53d2d4778d84d86d0','createIndex indexName=IDX_USER_EMAIL, tableName=USER_ENTITY; createIndex indexName=IDX_USER_ROLE_MAPPING, tableName=USER_ROLE_MAPPING; createIndex indexName=IDX_USER_GROUP_MAPPING, tableName=USER_GROUP_MEMBERSHIP; createIndex indexName=IDX_USER_CO...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('authz-2.0.0','psilva@redhat.com','META-INF/jpa-changelog-authz-2.0.0.xml','2026-11-19 11:12:33',27,'EXECUTED','9:43ed6b0da89ff77206289e87eaa9c024','createTable tableName=RESOURCE_SERVER; addPrimaryKey constraintName=CONSTRAINT_FARS, tableName=RESOURCE_SERVER; addUniqueConstraint constraintName=UK_AU8TT6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER; createTable tableName=RESOURCE_SERVER_RESOU...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('authz-2.5.1','psilva@redhat.com','META-INF/jpa-changelog-authz-2.5.1.xml','2026-11-19 11:12:33',28,'EXECUTED','9:44bae577f551b3738740281eceb4ea70','update tableName=RESOURCE_SERVER_POLICY','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('2.1.0-KEYCLOAK-5461','bburke@redhat.com','META-INF/jpa-changelog-2.1.0.xml','2026-11-19 11:12:33',29,'EXECUTED','9:bd88e1f833df0420b01e114533aee5e8','createTable tableName=BROKER_LINK; createTable tableName=FED_USER_ATTRIBUTE; createTable tableName=FED_USER_CONSENT; createTable tableName=FED_USER_CONSENT_ROLE; createTable tableName=FED_USER_CONSENT_PROT_MAPPER; createTable tableName=FED_USER_CR...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('2.2.0','bburke@redhat.com','META-INF/jpa-changelog-2.2.0.xml','2026-11-19 11:12:33',30,'EXECUTED','9:a7022af5267f019d020edfe316ef4371','addColumn tableName=ADMIN_EVENT_ENTITY; createTable tableName=CREDENTIAL_ATTRIBUTE; createTable tableName=FED_CREDENTIAL_ATTRIBUTE; modifyDataType columnName=VALUE, tableName=CREDENTIAL; addForeignKeyConstraint baseTableName=FED_CREDENTIAL_ATTRIBU...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('2.3.0','bburke@redhat.com','META-INF/jpa-changelog-2.3.0.xml','2026-11-19 11:12:33',31,'EXECUTED','9:fc155c394040654d6a79227e56f5e25a','createTable tableName=FEDERATED_USER; addPrimaryKey constraintName=CONSTR_FEDERATED_USER, tableName=FEDERATED_USER; dropDefaultValue columnName=TOTP, tableName=USER_ENTITY; dropColumn columnName=TOTP, tableName=USER_ENTITY; addColumn tableName=IDE...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('2.4.0','bburke@redhat.com','META-INF/jpa-changelog-2.4.0.xml','2026-11-19 11:12:33',32,'EXECUTED','9:eac4ffb2a14795e5dc7b426063e54d88','customChange','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('2.5.0','bburke@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 11:12:33',33,'EXECUTED','9:54937c05672568c4c64fc9524c1e9462','customChange; modifyDataType columnName=USER_ID, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('2.5.0-unicode-oracle','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 11:12:33',34,'MARK_RAN','9:aee49ba5209001b43085bdc06a4ce996','modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('2.5.0-unicode-other-dbs','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 11:12:33',35,'EXECUTED','9:33d72168746f81f98ae3a1e8e0ca3554','modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('2.5.0-duplicate-email-support','slawomir@dabek.name','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 11:12:33',36,'EXECUTED','9:61b6d3d7a4c0e0024b0c839da283da0c','addColumn tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('2.5.0-unique-group-names','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 11:12:33',37,'EXECUTED','9:8dcac7bdf7378e7d823cdfddebf72fda','addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('2.5.1','bburke@redhat.com','META-INF/jpa-changelog-2.5.1.xml','2026-11-19 11:12:33',38,'EXECUTED','9:a2b870802540cb3faa72098db5388af3','addColumn tableName=FED_USER_CONSENT','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('3.0.0','bburke@redhat.com','META-INF/jpa-changelog-3.0.0.xml','2026-11-19 11:12:33',39,'EXECUTED','9:132a67499ba24bcc54fb5cbdcfe7e4c0','addColumn tableName=IDENTITY_PROVIDER','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('3.2.0-fix','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 11:12:33',40,'MARK_RAN','9:938f894c032f5430f2b0fafb1a243462','addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('3.2.0-fix-with-keycloak-5416','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 11:12:33',41,'MARK_RAN','9:845c332ff1874dc5d35974b0babf3006','dropIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS; addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS; createIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('3.2.0-fix-offline-sessions','hmlnarik','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 11:12:33',42,'EXECUTED','9:fc86359c079781adc577c5a217e4d04c','customChange','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('3.2.0-fixed','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 11:12:34',43,'EXECUTED','9:59a64800e3c0d09b825f8a3b444fa8f4','addColumn tableName=REALM; dropPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_PK2, tableName=OFFLINE_CLIENT_SESSION; dropColumn columnName=CLIENT_SESSION_ID, tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_P...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('3.3.0','keycloak','META-INF/jpa-changelog-3.3.0.xml','2026-11-19 11:12:34',44,'EXECUTED','9:d48d6da5c6ccf667807f633fe489ce88','addColumn tableName=USER_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('authz-3.4.0.CR1-resource-server-pk-change-part1','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 11:12:34',45,'EXECUTED','9:dde36f7973e80d71fceee683bc5d2951','addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_RESOURCE; addColumn tableName=RESOURCE_SERVER_SCOPE','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('authz-3.4.0.CR1-resource-server-pk-change-part2-KEYCLOAK-6095','hmlnarik@redhat.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 11:12:34',46,'EXECUTED','9:b855e9b0a406b34fa323235a0cf4f640','customChange','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('authz-3.4.0.CR1-resource-server-pk-change-part3-fixed','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 11:12:34',47,'MARK_RAN','9:51abbacd7b416c50c4421a8cabf7927e','dropIndex indexName=IDX_RES_SERV_POL_RES_SERV, tableName=RESOURCE_SERVER_POLICY; dropIndex indexName=IDX_RES_SRV_RES_RES_SRV, tableName=RESOURCE_SERVER_RESOURCE; dropIndex indexName=IDX_RES_SRV_SCOPE_RES_SRV, tableName=RESOURCE_SERVER_SCOPE','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('authz-3.4.0.CR1-resource-server-pk-change-part3-fixed-nodropindex','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 11:12:35',48,'EXECUTED','9:bdc99e567b3398bac83263d375aad143','addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_POLICY; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_RESOURCE; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, ...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('authn-3.4.0.CR1-refresh-token-max-reuse','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 11:12:35',49,'EXECUTED','9:d198654156881c46bfba39abd7769e69','addColumn tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('3.4.0','keycloak','META-INF/jpa-changelog-3.4.0.xml','2026-11-19 11:12:35',50,'EXECUTED','9:cfdd8736332ccdd72c5256ccb42335db','addPrimaryKey constraintName=CONSTRAINT_REALM_DEFAULT_ROLES, tableName=REALM_DEFAULT_ROLES; addPrimaryKey constraintName=CONSTRAINT_COMPOSITE_ROLE, tableName=COMPOSITE_ROLE; addPrimaryKey constraintName=CONSTR_REALM_DEFAULT_GROUPS, tableName=REALM...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('3.4.0-KEYCLOAK-5230','hmlnarik@redhat.com','META-INF/jpa-changelog-3.4.0.xml','2026-11-19 11:12:35',51,'EXECUTED','9:7c84de3d9bd84d7f077607c1a4dcb714','createIndex indexName=IDX_FU_ATTRIBUTE, tableName=FED_USER_ATTRIBUTE; createIndex indexName=IDX_FU_CONSENT, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CONSENT_RU, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CREDENTIAL, t...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('3.4.1','psilva@redhat.com','META-INF/jpa-changelog-3.4.1.xml','2026-11-19 11:12:35',52,'EXECUTED','9:5a6bb36cbefb6a9d6928452c0852af2d','modifyDataType columnName=VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('3.4.2','keycloak','META-INF/jpa-changelog-3.4.2.xml','2026-11-19 11:12:35',53,'EXECUTED','9:8f23e334dbc59f82e0a328373ca6ced0','update tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('3.4.2-KEYCLOAK-5172','mkanis@redhat.com','META-INF/jpa-changelog-3.4.2.xml','2026-11-19 11:12:35',54,'EXECUTED','9:9156214268f09d970cdf0e1564d866af','update tableName=CLIENT','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('4.0.0-KEYCLOAK-6335','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 11:12:35',55,'EXECUTED','9:db806613b1ed154826c02610b7dbdf74','createTable tableName=CLIENT_AUTH_FLOW_BINDINGS; addPrimaryKey constraintName=C_CLI_FLOW_BIND, tableName=CLIENT_AUTH_FLOW_BINDINGS','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('4.0.0-CLEANUP-UNUSED-TABLE','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 11:12:35',56,'EXECUTED','9:229a041fb72d5beac76bb94a5fa709de','dropTable tableName=CLIENT_IDENTITY_PROV_MAPPING','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('4.0.0-KEYCLOAK-6228','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 11:12:36',57,'EXECUTED','9:079899dade9c1e683f26b2aa9ca6ff04','dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; dropNotNullConstraint columnName=CLIENT_ID, tableName=USER_CONSENT; addColumn tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHO...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('4.0.0-KEYCLOAK-5579-fixed','mposolda@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 11:12:36',58,'EXECUTED','9:139b79bcbbfe903bb1c2d2a4dbf001d9','dropForeignKeyConstraint baseTableName=CLIENT_TEMPLATE_ATTRIBUTES, constraintName=FK_CL_TEMPL_ATTR_TEMPL; renameTable newTableName=CLIENT_SCOPE_ATTRIBUTES, oldTableName=CLIENT_TEMPLATE_ATTRIBUTES; renameColumn newColumnName=SCOPE_ID, oldColumnName...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('authz-4.0.0.CR1','psilva@redhat.com','META-INF/jpa-changelog-authz-4.0.0.CR1.xml','2026-11-19 11:12:36',59,'EXECUTED','9:b55738ad889860c625ba2bf483495a04','createTable tableName=RESOURCE_SERVER_PERM_TICKET; addPrimaryKey constraintName=CONSTRAINT_FAPMT, tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRHO213XCX4WNKOG82SSPMT...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('authz-4.0.0.Beta3','psilva@redhat.com','META-INF/jpa-changelog-authz-4.0.0.Beta3.xml','2026-11-19 11:12:36',60,'EXECUTED','9:e0057eac39aa8fc8e09ac6cfa4ae15fe','addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRPO2128CX4WNKOG82SSRFY, referencedTableName=RESOURCE_SERVER_POLICY','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('authz-4.2.0.Final','mhajas@redhat.com','META-INF/jpa-changelog-authz-4.2.0.Final.xml','2026-11-19 11:12:36',61,'EXECUTED','9:42a33806f3a0443fe0e7feeec821326c','createTable tableName=RESOURCE_URIS; addForeignKeyConstraint baseTableName=RESOURCE_URIS, constraintName=FK_RESOURCE_SERVER_URIS, referencedTableName=RESOURCE_SERVER_RESOURCE; customChange; dropColumn columnName=URI, tableName=RESOURCE_SERVER_RESO...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('authz-4.2.0.Final-KEYCLOAK-9944','hmlnarik@redhat.com','META-INF/jpa-changelog-authz-4.2.0.Final.xml','2026-11-19 11:12:36',62,'EXECUTED','9:9968206fca46eecc1f51db9c024bfe56','addPrimaryKey constraintName=CONSTRAINT_RESOUR_URIS_PK, tableName=RESOURCE_URIS','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('4.2.0-KEYCLOAK-6313','wadahiro@gmail.com','META-INF/jpa-changelog-4.2.0.xml','2026-11-19 11:12:36',63,'EXECUTED','9:92143a6daea0a3f3b8f598c97ce55c3d','addColumn tableName=REQUIRED_ACTION_PROVIDER','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('4.3.0-KEYCLOAK-7984','wadahiro@gmail.com','META-INF/jpa-changelog-4.3.0.xml','2026-11-19 11:12:36',64,'EXECUTED','9:82bab26a27195d889fb0429003b18f40','update tableName=REQUIRED_ACTION_PROVIDER','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('4.6.0-KEYCLOAK-7950','psilva@redhat.com','META-INF/jpa-changelog-4.6.0.xml','2026-11-19 11:12:36',65,'EXECUTED','9:e590c88ddc0b38b0ae4249bbfcb5abc3','update tableName=RESOURCE_SERVER_RESOURCE','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('4.6.0-KEYCLOAK-8377','keycloak','META-INF/jpa-changelog-4.6.0.xml','2026-11-19 11:12:36',66,'EXECUTED','9:5c1f475536118dbdc38d5d7977950cc0','createTable tableName=ROLE_ATTRIBUTE; addPrimaryKey constraintName=CONSTRAINT_ROLE_ATTRIBUTE_PK, tableName=ROLE_ATTRIBUTE; addForeignKeyConstraint baseTableName=ROLE_ATTRIBUTE, constraintName=FK_ROLE_ATTRIBUTE_ID, referencedTableName=KEYCLOAK_ROLE...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('4.6.0-KEYCLOAK-8555','gideonray@gmail.com','META-INF/jpa-changelog-4.6.0.xml','2026-11-19 11:12:36',67,'EXECUTED','9:e7c9f5f9c4d67ccbbcc215440c718a17','createIndex indexName=IDX_COMPONENT_PROVIDER_TYPE, tableName=COMPONENT','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('4.7.0-KEYCLOAK-1267','sguilhen@redhat.com','META-INF/jpa-changelog-4.7.0.xml','2026-11-19 11:12:36',68,'EXECUTED','9:88e0bfdda924690d6f4e430c53447dd5','addColumn tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('4.7.0-KEYCLOAK-7275','keycloak','META-INF/jpa-changelog-4.7.0.xml','2026-11-19 11:12:36',69,'EXECUTED','9:f53177f137e1c46b6a88c59ec1cb5218','renameColumn newColumnName=CREATED_ON, oldColumnName=LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION; addNotNullConstraint columnName=CREATED_ON, tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_USER_SESSION; customChange; createIn...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('4.8.0-KEYCLOAK-8835','sguilhen@redhat.com','META-INF/jpa-changelog-4.8.0.xml','2026-11-19 11:12:36',70,'EXECUTED','9:a74d33da4dc42a37ec27121580d1459f','addNotNullConstraint columnName=SSO_MAX_LIFESPAN_REMEMBER_ME, tableName=REALM; addNotNullConstraint columnName=SSO_IDLE_TIMEOUT_REMEMBER_ME, tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('authz-7.0.0-KEYCLOAK-10443','psilva@redhat.com','META-INF/jpa-changelog-authz-7.0.0.xml','2026-11-19 11:12:36',71,'EXECUTED','9:fd4ade7b90c3b67fae0bfcfcb42dfb5f','addColumn tableName=RESOURCE_SERVER','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('8.0.0-adding-credential-columns','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 11:12:37',72,'EXECUTED','9:aa072ad090bbba210d8f18781b8cebf4','addColumn tableName=CREDENTIAL; addColumn tableName=FED_USER_CREDENTIAL','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('8.0.0-updating-credential-data-not-oracle-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 11:12:37',73,'EXECUTED','9:1ae6be29bab7c2aa376f6983b932be37','update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('8.0.0-updating-credential-data-oracle-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 11:12:37',74,'MARK_RAN','9:14706f286953fc9a25286dbd8fb30d97','update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('8.0.0-credential-cleanup-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 11:12:37',75,'EXECUTED','9:2b9cc12779be32c5b40e2e67711a218b','dropDefaultValue columnName=COUNTER, tableName=CREDENTIAL; dropDefaultValue columnName=DIGITS, tableName=CREDENTIAL; dropDefaultValue columnName=PERIOD, tableName=CREDENTIAL; dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; dropColumn ...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('8.0.0-resource-tag-support','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 11:12:37',76,'EXECUTED','9:91fa186ce7a5af127a2d7a91ee083cc5','addColumn tableName=MIGRATION_MODEL; createIndex indexName=IDX_UPDATE_TIME, tableName=MIGRATION_MODEL','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('9.0.0-always-display-client','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 11:12:37',77,'EXECUTED','9:6335e5c94e83a2639ccd68dd24e2e5ad','addColumn tableName=CLIENT','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('9.0.0-drop-constraints-for-column-increase','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 11:12:37',78,'MARK_RAN','9:6bdb5658951e028bfe16fa0a8228b530','dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5PMT, tableName=RESOURCE_SERVER_PERM_TICKET; dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER_RESOURCE; dropPrimaryKey constraintName=CONSTRAINT_O...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('9.0.0-increase-column-size-federated-fk','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 11:12:37',79,'EXECUTED','9:d5bc15a64117ccad481ce8792d4c608f','modifyDataType columnName=CLIENT_ID, tableName=FED_USER_CONSENT; modifyDataType columnName=CLIENT_REALM_CONSTRAINT, tableName=KEYCLOAK_ROLE; modifyDataType columnName=OWNER, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=CLIENT_ID, ta...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('9.0.0-recreate-constraints-after-column-increase','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 11:12:37',80,'MARK_RAN','9:077cba51999515f4d3e7ad5619ab592c','addNotNullConstraint columnName=CLIENT_ID, tableName=OFFLINE_CLIENT_SESSION; addNotNullConstraint columnName=OWNER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNullConstraint columnName=REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNull...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('9.0.1-add-index-to-client.client_id','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 11:12:37',81,'EXECUTED','9:be969f08a163bf47c6b9e9ead8ac2afb','createIndex indexName=IDX_CLIENT_ID, tableName=CLIENT','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('9.0.1-KEYCLOAK-12579-drop-constraints','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 11:12:37',82,'MARK_RAN','9:6d3bb4408ba5a72f39bd8a0b301ec6e3','dropUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('9.0.1-KEYCLOAK-12579-add-not-null-constraint','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 11:12:37',83,'EXECUTED','9:966bda61e46bebf3cc39518fbed52fa7','addNotNullConstraint columnName=PARENT_GROUP, tableName=KEYCLOAK_GROUP','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('9.0.1-KEYCLOAK-12579-recreate-constraints','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 11:12:37',84,'MARK_RAN','9:8dcac7bdf7378e7d823cdfddebf72fda','addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('9.0.1-add-index-to-events','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 11:12:37',85,'EXECUTED','9:7d93d602352a30c0c317e6a609b56599','createIndex indexName=IDX_EVENT_TIME, tableName=EVENT_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('map-remove-ri','keycloak','META-INF/jpa-changelog-11.0.0.xml','2026-11-19 11:12:37',86,'EXECUTED','9:71c5969e6cdd8d7b6f47cebc86d37627','dropForeignKeyConstraint baseTableName=REALM, constraintName=FK_TRAF444KK6QRKMS7N56AIWQ5Y; dropForeignKeyConstraint baseTableName=KEYCLOAK_ROLE, constraintName=FK_KJHO5LE2C0RAL09FL8CM9WFW9','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('map-remove-ri','keycloak','META-INF/jpa-changelog-12.0.0.xml','2026-11-19 11:12:37',87,'EXECUTED','9:a9ba7d47f065f041b7da856a81762021','dropForeignKeyConstraint baseTableName=REALM_DEFAULT_GROUPS, constraintName=FK_DEF_GROUPS_GROUP; dropForeignKeyConstraint baseTableName=REALM_DEFAULT_ROLES, constraintName=FK_H4WPD7W4HSOOLNI3H0SW7BTJE; dropForeignKeyConstraint baseTableName=CLIENT...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('12.1.0-add-realm-localization-table','keycloak','META-INF/jpa-changelog-12.0.0.xml','2026-11-19 11:12:37',88,'EXECUTED','9:fffabce2bc01e1a8f5110d5278500065','createTable tableName=REALM_LOCALIZATIONS; addPrimaryKey tableName=REALM_LOCALIZATIONS','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('default-roles','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:12:37',89,'EXECUTED','9:fa8a5b5445e3857f4b010bafb5009957','addColumn tableName=REALM; customChange','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('default-roles-cleanup','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:12:37',90,'EXECUTED','9:67ac3241df9a8582d591c5ed87125f39','dropTable tableName=REALM_DEFAULT_ROLES; dropTable tableName=CLIENT_DEFAULT_ROLES','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('13.0.0-KEYCLOAK-16844','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:12:37',91,'EXECUTED','9:ad1194d66c937e3ffc82386c050ba089','createIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('map-remove-ri-13.0.0','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:12:37',92,'EXECUTED','9:d9be619d94af5a2f5d07b9f003543b91','dropForeignKeyConstraint baseTableName=DEFAULT_CLIENT_SCOPE, constraintName=FK_R_DEF_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SCOPE_CLIENT, constraintName=FK_C_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SC...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('13.0.0-KEYCLOAK-17992-drop-constraints','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:12:37',93,'MARK_RAN','9:544d201116a0fcc5a5da0925fbbc3bde','dropPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CLSCOPE_CL, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CL_CLSCOPE, tableName=CLIENT_SCOPE_CLIENT','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('13.0.0-increase-column-size-federated','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:12:37',94,'EXECUTED','9:43c0c1055b6761b4b3e89de76d612ccf','modifyDataType columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; modifyDataType columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('13.0.0-KEYCLOAK-17992-recreate-constraints','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:12:37',95,'MARK_RAN','9:8bd711fd0330f4fe980494ca43ab1139','addNotNullConstraint columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; addNotNullConstraint columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT; addPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; createIndex indexName=...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('json-string-accomodation-fixed','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:12:37',96,'EXECUTED','9:e07d2bc0970c348bb06fb63b1f82ddbf','addColumn tableName=REALM_ATTRIBUTE; update tableName=REALM_ATTRIBUTE; dropColumn columnName=VALUE, tableName=REALM_ATTRIBUTE; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=REALM_ATTRIBUTE','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('14.0.0-KEYCLOAK-11019','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:12:37',97,'EXECUTED','9:24fb8611e97f29989bea412aa38d12b7','createIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USER, tableName=OFFLINE_USER_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('14.0.0-KEYCLOAK-18286','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:12:37',98,'MARK_RAN','9:259f89014ce2506ee84740cbf7163aa7','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('14.0.0-KEYCLOAK-18286-revert','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:12:37',99,'MARK_RAN','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('14.0.0-KEYCLOAK-18286-supported-dbs','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:12:37',100,'EXECUTED','9:bd2bd0fc7768cf0845ac96a8786fa735','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('14.0.0-KEYCLOAK-18286-unsupported-dbs','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:12:37',101,'MARK_RAN','9:d3d977031d431db16e2c181ce49d73e9','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('KEYCLOAK-17267-add-index-to-user-attributes','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:12:37',102,'EXECUTED','9:0b305d8d1277f3a89a0a53a659ad274c','createIndex indexName=IDX_USER_ATTRIBUTE_NAME, tableName=USER_ATTRIBUTE','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('KEYCLOAK-18146-add-saml-art-binding-identifier','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:12:37',103,'EXECUTED','9:2c374ad2cdfe20e2905a84c8fac48460','customChange','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('15.0.0-KEYCLOAK-18467','keycloak','META-INF/jpa-changelog-15.0.0.xml','2026-11-19 11:12:37',104,'EXECUTED','9:47a760639ac597360a8219f5b768b4de','addColumn tableName=REALM_LOCALIZATIONS; update tableName=REALM_LOCALIZATIONS; dropColumn columnName=TEXTS, tableName=REALM_LOCALIZATIONS; renameColumn newColumnName=TEXTS, oldColumnName=TEXTS_NEW, tableName=REALM_LOCALIZATIONS; addNotNullConstrai...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('17.0.0-9562','keycloak','META-INF/jpa-changelog-17.0.0.xml','2026-11-19 11:12:37',105,'EXECUTED','9:a6272f0576727dd8cad2522335f5d99e','createIndex indexName=IDX_USER_SERVICE_ACCOUNT, tableName=USER_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('18.0.0-10625-IDX_ADMIN_EVENT_TIME','keycloak','META-INF/jpa-changelog-18.0.0.xml','2026-11-19 11:12:37',106,'EXECUTED','9:015479dbd691d9cc8669282f4828c41d','createIndex indexName=IDX_ADMIN_EVENT_TIME, tableName=ADMIN_EVENT_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('18.0.15-30992-index-consent','keycloak','META-INF/jpa-changelog-18.0.15.xml','2026-11-19 11:12:37',107,'EXECUTED','9:80071ede7a05604b1f4906f3bf3b00f0','createIndex indexName=IDX_USCONSENT_SCOPE_ID, tableName=USER_CONSENT_CLIENT_SCOPE','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('19.0.0-10135','keycloak','META-INF/jpa-changelog-19.0.0.xml','2026-11-19 11:12:37',108,'EXECUTED','9:9518e495fdd22f78ad6425cc30630221','customChange','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('20.0.0-12964-supported-dbs','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-19 11:12:37',109,'EXECUTED','9:f2e1331a71e0aa85e5608fe42f7f681c','createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('20.0.0-12964-unsupported-dbs','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-19 11:12:37',110,'MARK_RAN','9:1a6fcaa85e20bdeae0a9ce49b41946a5','createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('client-attributes-string-accomodation-fixed','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-19 11:12:37',111,'EXECUTED','9:3f332e13e90739ed0c35b0b25b7822ca','addColumn tableName=CLIENT_ATTRIBUTES; update tableName=CLIENT_ATTRIBUTES; dropColumn columnName=VALUE, tableName=CLIENT_ATTRIBUTES; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('21.0.2-17277','keycloak','META-INF/jpa-changelog-21.0.2.xml','2026-11-19 11:12:37',112,'EXECUTED','9:7ee1f7a3fb8f5588f171fb9a6ab623c0','customChange','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('21.1.0-19404','keycloak','META-INF/jpa-changelog-21.1.0.xml','2026-11-19 11:12:37',113,'EXECUTED','9:3d7e830b52f33676b9d64f7f2b2ea634','modifyDataType columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=LOGIC, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=POLICY_ENFORCE_MODE, tableName=RESOURCE_SERVER','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('21.1.0-19404-2','keycloak','META-INF/jpa-changelog-21.1.0.xml','2026-11-19 11:12:37',114,'MARK_RAN','9:627d032e3ef2c06c0e1f73d2ae25c26c','addColumn tableName=RESOURCE_SERVER_POLICY; update tableName=RESOURCE_SERVER_POLICY; dropColumn columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; renameColumn newColumnName=DECISION_STRATEGY, oldColumnName=DECISION_STRATEGY_NEW, tabl...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('22.0.0-17484-updated','keycloak','META-INF/jpa-changelog-22.0.0.xml','2026-11-19 11:12:37',115,'EXECUTED','9:90af0bfd30cafc17b9f4d6eccd92b8b3','customChange','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('22.0.5-24031','keycloak','META-INF/jpa-changelog-22.0.0.xml','2026-11-19 11:12:37',116,'MARK_RAN','9:a60d2d7b315ec2d3eba9e2f145f9df28','customChange','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('23.0.0-12062','keycloak','META-INF/jpa-changelog-23.0.0.xml','2026-11-19 11:12:37',117,'EXECUTED','9:2168fbe728fec46ae9baf15bf80927b8','addColumn tableName=COMPONENT_CONFIG; update tableName=COMPONENT_CONFIG; dropColumn columnName=VALUE, tableName=COMPONENT_CONFIG; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=COMPONENT_CONFIG','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('23.0.0-17258','keycloak','META-INF/jpa-changelog-23.0.0.xml','2026-11-19 11:12:37',118,'EXECUTED','9:36506d679a83bbfda85a27ea1864dca8','addColumn tableName=EVENT_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('24.0.0-9758','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 11:12:37',119,'EXECUTED','9:502c557a5189f600f0f445a9b49ebbce','addColumn tableName=USER_ATTRIBUTE; addColumn tableName=FED_USER_ATTRIBUTE; createIndex indexName=USER_ATTR_LONG_VALUES, tableName=USER_ATTRIBUTE; createIndex indexName=FED_USER_ATTR_LONG_VALUES, tableName=FED_USER_ATTRIBUTE; createIndex indexName...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('24.0.0-9758-2','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 11:12:37',120,'EXECUTED','9:bf0fdee10afdf597a987adbf291db7b2','customChange','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('24.0.0-26618-drop-index-if-present','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 11:12:38',121,'EXECUTED','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('24.0.0-26618-reindex','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 11:12:38',122,'EXECUTED','9:bd2bd0fc7768cf0845ac96a8786fa735','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('24.0.2-27228','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-19 11:12:38',123,'EXECUTED','9:eaee11f6b8aa25d2cc6a84fb86fc6238','customChange','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('24.0.2-27967-drop-index-if-present','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-19 11:12:38',124,'MARK_RAN','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('24.0.2-27967-reindex','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-19 11:12:38',125,'MARK_RAN','9:d3d977031d431db16e2c181ce49d73e9','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('25.0.0-28265-tables','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:12:38',126,'EXECUTED','9:deda2df035df23388af95bbd36c17cef','addColumn tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_CLIENT_SESSION','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('25.0.0-28265-index-creation','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:12:38',127,'EXECUTED','9:3e96709818458ae49f3c679ae58d263a','createIndex indexName=IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('25.0.0-28265-index-cleanup-uss-createdon','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:12:38',128,'EXECUTED','9:78ab4fc129ed5e8265dbcc3485fba92f','dropIndex indexName=IDX_OFFLINE_USS_CREATEDON, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('25.0.0-28265-index-cleanup-uss-preload','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:12:38',129,'EXECUTED','9:de5f7c1f7e10994ed8b62e621d20eaab','dropIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('25.0.0-28265-index-cleanup-uss-by-usersess','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:12:38',130,'EXECUTED','9:6eee220d024e38e89c799417ec33667f','dropIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('25.0.0-28265-index-cleanup-css-preload','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:12:38',131,'EXECUTED','9:5411d2fb2891d3e8d63ddb55dfa3c0c9','dropIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('25.0.0-28265-index-2-mysql','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:12:38',132,'EXECUTED','9:b7ef76036d3126bb83c2423bf4d449d6','createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('25.0.0-28265-index-2-not-mysql','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:12:38',133,'MARK_RAN','9:23396cf51ab8bc1ae6f0cac7f9f6fcf7','createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('25.0.0-org','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:12:38',134,'EXECUTED','9:5c859965c2c9b9c72136c360649af157','createTable tableName=ORG; addUniqueConstraint constraintName=UK_ORG_NAME, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_GROUP, tableName=ORG; createTable tableName=ORG_DOMAIN','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('unique-consentuser','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:12:38',135,'MARK_RAN','9:5857626a2ea8767e9a6c66bf3a2cb32f','customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('unique-consentuser-mysql','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:12:38',136,'EXECUTED','9:b79478aad5adaa1bc428e31563f55e8e','customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('25.0.0-28861-index-creation','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:12:38',137,'EXECUTED','9:b9acb58ac958d9ada0fe12a5d4794ab1','createIndex indexName=IDX_PERM_TICKET_REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; createIndex indexName=IDX_PERM_TICKET_OWNER, tableName=RESOURCE_SERVER_PERM_TICKET','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('26.0.0-org-alias','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:12:38',138,'EXECUTED','9:6ef7d63e4412b3c2d66ed179159886a4','addColumn tableName=ORG; update tableName=ORG; addNotNullConstraint columnName=ALIAS, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_ALIAS, tableName=ORG','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('26.0.0-org-group','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:12:38',139,'EXECUTED','9:da8e8087d80ef2ace4f89d8c5b9ca223','addColumn tableName=KEYCLOAK_GROUP; update tableName=KEYCLOAK_GROUP; addNotNullConstraint columnName=TYPE, tableName=KEYCLOAK_GROUP; customChange','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('26.0.0-org-indexes','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:12:38',140,'EXECUTED','9:79b05dcd610a8c7f25ec05135eec0857','createIndex indexName=IDX_ORG_DOMAIN_ORG_ID, tableName=ORG_DOMAIN','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('26.0.0-org-group-membership','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:12:38',141,'EXECUTED','9:a6ace2ce583a421d89b01ba2a28dc2d4','addColumn tableName=USER_GROUP_MEMBERSHIP; update tableName=USER_GROUP_MEMBERSHIP; addNotNullConstraint columnName=MEMBERSHIP_TYPE, tableName=USER_GROUP_MEMBERSHIP','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('31296-persist-revoked-access-tokens','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:12:38',142,'EXECUTED','9:64ef94489d42a358e8304b0e245f0ed4','createTable tableName=REVOKED_TOKEN; addPrimaryKey constraintName=CONSTRAINT_RT, tableName=REVOKED_TOKEN','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('31725-index-persist-revoked-access-tokens','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:12:38',143,'EXECUTED','9:b994246ec2bf7c94da881e1d28782c7b','createIndex indexName=IDX_REV_TOKEN_ON_EXPIRE, tableName=REVOKED_TOKEN','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('26.0.0-idps-for-login','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:12:38',144,'EXECUTED','9:51f5fffadf986983d4bd59582c6c1604','addColumn tableName=IDENTITY_PROVIDER; createIndex indexName=IDX_IDP_REALM_ORG, tableName=IDENTITY_PROVIDER; createIndex indexName=IDX_IDP_FOR_LOGIN, tableName=IDENTITY_PROVIDER; customChange','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('26.0.0-32583-drop-redundant-index-on-client-session','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:12:38',145,'EXECUTED','9:24972d83bf27317a055d234187bb4af9','dropIndex indexName=IDX_US_SESS_ID_ON_CL_SESS, tableName=OFFLINE_CLIENT_SESSION','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('26.0.0.32582-remove-tables-user-session-user-session-note-and-client-session','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:12:38',146,'EXECUTED','9:febdc0f47f2ed241c59e60f58c3ceea5','dropTable tableName=CLIENT_SESSION_ROLE; dropTable tableName=CLIENT_SESSION_NOTE; dropTable tableName=CLIENT_SESSION_PROT_MAPPER; dropTable tableName=CLIENT_SESSION_AUTH_STATUS; dropTable tableName=CLIENT_USER_SESSION_NOTE; dropTable tableName=CLI...','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('26.0.0-33201-org-redirect-url','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:12:38',147,'EXECUTED','9:4d0e22b0ac68ebe9794fa9cb752ea660','addColumn tableName=ORG','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('29399-jdbc-ping-default','keycloak','META-INF/jpa-changelog-26.1.0.xml','2026-11-19 11:12:38',148,'EXECUTED','9:007dbe99d7203fca403b89d4edfdf21e','createTable tableName=JGROUPS_PING; addPrimaryKey constraintName=CONSTRAINT_JGROUPS_PING, tableName=JGROUPS_PING','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('26.1.0-34013','keycloak','META-INF/jpa-changelog-26.1.0.xml','2026-11-19 11:12:38',149,'EXECUTED','9:e6b686a15759aef99a6d758a5c4c6a26','addColumn tableName=ADMIN_EVENT_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('26.1.0-34380','keycloak','META-INF/jpa-changelog-26.1.0.xml','2026-11-19 11:12:38',150,'EXECUTED','9:ac8b9edb7c2b6c17a1c7a11fcf5ccf01','dropTable tableName=USERNAME_LOGIN_FAILURE','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('26.2.0-36750','keycloak','META-INF/jpa-changelog-26.2.0.xml','2026-11-19 11:12:38',151,'EXECUTED','9:b49ce951c22f7eb16480ff085640a33a','createTable tableName=SERVER_CONFIG','',NULL,'4.29.1',NULL,NULL,'5086748770'),
('26.2.0-26106','keycloak','META-INF/jpa-changelog-26.2.0.xml','2026-11-19 11:12:38',152,'EXECUTED','9:b5877d5dab7d10ff3a9d209d7beb6680','addColumn tableName=CREDENTIAL','',NULL,'4.29.1',NULL,NULL,'5086748770');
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
  `LOCKED` tinyint(1) NOT NULL,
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
(1000,0,NULL,NULL);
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
  `DEFAULT_SCOPE` tinyint(1) NOT NULL DEFAULT 0,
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
('79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','1eb90651-efc7-4196-95d1-1cd88eee5e9d',0),
('79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','3feb2a51-493f-4f24-8b6f-8c2658a5c8bd',1),
('79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','4e9975a4-3432-4d39-847c-44c7be4a8f91',1),
('79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','5d500397-f4f0-4d00-8d3e-f743a4bdd8ca',1),
('79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','712020ee-6bab-40c1-9ded-73ad6c15e3d4',0),
('79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','90a71231-132d-4306-b6dc-a368df31dcf9',1),
('79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','93bbfa1e-c0b1-4357-89cc-cd924633c2ab',1),
('79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','a55752fc-db39-413e-86a7-153956383338',0),
('79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','acb9b5b8-afa0-469f-ad1f-1059dd95517d',0),
('79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','dc7b6a28-eb3d-41bd-8d1d-62c6715a5da5',1),
('79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','dfaa5422-8e72-4ed9-8c5b-693b4501065b',0),
('79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','e9b381ee-ee08-4c57-9121-a95a271c8661',1),
('79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','fbf809c6-af29-4508-a019-ed8280603aa7',1);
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
  `ENABLED` tinyint(1) NOT NULL DEFAULT 0,
  `PROVIDER_ALIAS` varchar(255) DEFAULT NULL,
  `PROVIDER_ID` varchar(255) DEFAULT NULL,
  `STORE_TOKEN` tinyint(1) NOT NULL DEFAULT 0,
  `AUTHENTICATE_BY_DEFAULT` tinyint(1) NOT NULL DEFAULT 0,
  `REALM_ID` varchar(36) DEFAULT NULL,
  `ADD_TOKEN_ROLE` tinyint(1) NOT NULL DEFAULT 1,
  `TRUST_EMAIL` tinyint(1) NOT NULL DEFAULT 0,
  `FIRST_BROKER_LOGIN_FLOW_ID` varchar(36) DEFAULT NULL,
  `POST_BROKER_LOGIN_FLOW_ID` varchar(36) DEFAULT NULL,
  `PROVIDER_DISPLAY_NAME` varchar(255) DEFAULT NULL,
  `LINK_ONLY` tinyint(1) NOT NULL DEFAULT 0,
  `ORGANIZATION_ID` varchar(255) DEFAULT NULL,
  `HIDE_ON_LOGIN` tinyint(1) DEFAULT 0,
  PRIMARY KEY (`INTERNAL_ID`),
  UNIQUE KEY `UK_2DAELWNIBJI49AVXSRTUF6XJ33` (`PROVIDER_ALIAS`,`REALM_ID`),
  KEY `IDX_IDENT_PROV_REALM` (`REALM_ID`),
  KEY `IDX_IDP_REALM_ORG` (`REALM_ID`,`ORGANIZATION_ID`),
  KEY `IDX_IDP_FOR_LOGIN` (`REALM_ID`,`ENABLED`,`LINK_ONLY`,`HIDE_ON_LOGIN`,`ORGANIZATION_ID`),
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
-- Table structure for table `JGROUPS_PING`
--

DROP TABLE IF EXISTS `JGROUPS_PING`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `JGROUPS_PING` (
  `address` varchar(200) NOT NULL,
  `name` varchar(200) DEFAULT NULL,
  `cluster_name` varchar(200) NOT NULL,
  `ip` varchar(200) NOT NULL,
  `coord` tinyint(1) DEFAULT NULL,
  PRIMARY KEY (`address`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `JGROUPS_PING`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `JGROUPS_PING` WRITE;
/*!40000 ALTER TABLE `JGROUPS_PING` DISABLE KEYS */;
INSERT INTO `JGROUPS_PING` VALUES
('uuid://a31a8e4a-b862-4138-b64e-7cb46453f303','2ecbb048ab9a-20534','ISPN','192.168.80.3:7800',1);
/*!40000 ALTER TABLE `JGROUPS_PING` ENABLE KEYS */;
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
  `TYPE` int(11) NOT NULL,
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
  `CLIENT_ROLE` tinyint(1) DEFAULT NULL,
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
('0013f1e4-dec8-45da-912f-af3f1498a4f3','cd57200f-a5ba-466e-9d3a-443c2dd2befd',1,'${role_manage-account-links}','manage-account-links','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','cd57200f-a5ba-466e-9d3a-443c2dd2befd',NULL),
('0739be05-f4b5-4d6c-b246-9d42556732df','30f8905f-9059-4f77-8555-ccb582f4dab8',1,'${role_view-events}','view-events','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','30f8905f-9059-4f77-8555-ccb582f4dab8',NULL),
('24ce5f3a-34d6-4e93-826f-6cf6f6d65537','cd57200f-a5ba-466e-9d3a-443c2dd2befd',1,'${role_view-applications}','view-applications','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','cd57200f-a5ba-466e-9d3a-443c2dd2befd',NULL),
('2f42488f-edad-4df9-a871-d7a867e74826','30f8905f-9059-4f77-8555-ccb582f4dab8',1,'${role_view-authorization}','view-authorization','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','30f8905f-9059-4f77-8555-ccb582f4dab8',NULL),
('3f8e3196-2325-43d8-9265-5ec3c92be386','cd57200f-a5ba-466e-9d3a-443c2dd2befd',1,'${role_delete-account}','delete-account','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','cd57200f-a5ba-466e-9d3a-443c2dd2befd',NULL),
('43108f49-80af-48e4-bce3-d15a9ac4d491','cd57200f-a5ba-466e-9d3a-443c2dd2befd',1,'${role_manage-account}','manage-account','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','cd57200f-a5ba-466e-9d3a-443c2dd2befd',NULL),
('441c577f-a656-4824-aee6-22e50f9b0e66','cd57200f-a5ba-466e-9d3a-443c2dd2befd',1,'${role_view-consent}','view-consent','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','cd57200f-a5ba-466e-9d3a-443c2dd2befd',NULL),
('4487b86a-b1f3-438b-a337-0bd38cc559e5','30f8905f-9059-4f77-8555-ccb582f4dab8',1,'${role_view-realm}','view-realm','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','30f8905f-9059-4f77-8555-ccb582f4dab8',NULL),
('4d02a59d-85d5-4c74-be7e-2e00b179aa37','30f8905f-9059-4f77-8555-ccb582f4dab8',1,'${role_query-clients}','query-clients','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','30f8905f-9059-4f77-8555-ccb582f4dab8',NULL),
('4ec7cbef-72bf-41b7-b33d-bc2b833e628e','cd57200f-a5ba-466e-9d3a-443c2dd2befd',1,'${role_manage-consent}','manage-consent','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','cd57200f-a5ba-466e-9d3a-443c2dd2befd',NULL),
('5c98ea92-ad7c-43dd-8118-b3021c1002e4','30f8905f-9059-4f77-8555-ccb582f4dab8',1,'${role_create-client}','create-client','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','30f8905f-9059-4f77-8555-ccb582f4dab8',NULL),
('60a52189-992c-47c7-9686-311294f49faa','30f8905f-9059-4f77-8555-ccb582f4dab8',1,'${role_view-clients}','view-clients','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','30f8905f-9059-4f77-8555-ccb582f4dab8',NULL),
('6280f2a3-a881-4291-8eaf-16246ab6b7f1','30f8905f-9059-4f77-8555-ccb582f4dab8',1,'${role_manage-authorization}','manage-authorization','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','30f8905f-9059-4f77-8555-ccb582f4dab8',NULL),
('7b896a61-00d5-47a9-839c-7e80ed9475c0','cd57200f-a5ba-466e-9d3a-443c2dd2befd',1,'${role_view-groups}','view-groups','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','cd57200f-a5ba-466e-9d3a-443c2dd2befd',NULL),
('7d5036c6-c1a2-42e5-a8fd-c202884bb4e8','30f8905f-9059-4f77-8555-ccb582f4dab8',1,'${role_query-realms}','query-realms','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','30f8905f-9059-4f77-8555-ccb582f4dab8',NULL),
('801d6896-c0e6-460a-9b08-e8eb63d28725','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',0,'${role_admin}','admin','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',NULL,NULL),
('89844c93-1c2a-42a6-930d-906b522f85a9','30f8905f-9059-4f77-8555-ccb582f4dab8',1,'${role_manage-events}','manage-events','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','30f8905f-9059-4f77-8555-ccb582f4dab8',NULL),
('a428f597-88c5-43b8-8790-2cbcf16ab390','30f8905f-9059-4f77-8555-ccb582f4dab8',1,'${role_manage-identity-providers}','manage-identity-providers','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','30f8905f-9059-4f77-8555-ccb582f4dab8',NULL),
('a6914a02-8f1d-4c2d-99a5-9292f6c8e13d','30f8905f-9059-4f77-8555-ccb582f4dab8',1,'${role_query-users}','query-users','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','30f8905f-9059-4f77-8555-ccb582f4dab8',NULL),
('ad8f9410-ab29-4d53-be8a-6fabc65543c6','dd712816-efe4-4563-886b-84e9031b5d15',1,'${role_read-token}','read-token','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','dd712816-efe4-4563-886b-84e9031b5d15',NULL),
('b4dd0d2a-082a-4353-bfa4-99eb6c521f52','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',0,'${role_uma_authorization}','uma_authorization','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',NULL,NULL),
('bbd589e4-a735-4404-bf3a-2c63450ddaa2','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',0,'${role_default-roles}','default-roles-master','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',NULL,NULL),
('c301d85f-39c6-4f01-86b5-be2eeabbb4b6','30f8905f-9059-4f77-8555-ccb582f4dab8',1,'${role_manage-clients}','manage-clients','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','30f8905f-9059-4f77-8555-ccb582f4dab8',NULL),
('c4e98e79-a25c-47b0-8c2c-8d41da53f2b6','30f8905f-9059-4f77-8555-ccb582f4dab8',1,'${role_impersonation}','impersonation','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','30f8905f-9059-4f77-8555-ccb582f4dab8',NULL),
('ce6fd76b-6d93-4378-a5d0-a30702ca9ee2','30f8905f-9059-4f77-8555-ccb582f4dab8',1,'${role_manage-users}','manage-users','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','30f8905f-9059-4f77-8555-ccb582f4dab8',NULL),
('de75f7ba-2f06-4848-9ad9-546ecb6d429d','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',0,'${role_offline-access}','offline_access','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',NULL,NULL),
('e1ca0a17-5ac5-4d9e-aac1-daddb97a2a82','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',0,'${role_create-realm}','create-realm','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',NULL,NULL),
('e2c5e4ac-0c75-43a0-8ed4-b2445b0a8adf','30f8905f-9059-4f77-8555-ccb582f4dab8',1,'${role_query-groups}','query-groups','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','30f8905f-9059-4f77-8555-ccb582f4dab8',NULL),
('e9d18d2c-44c9-468e-a340-62e54253b173','cd57200f-a5ba-466e-9d3a-443c2dd2befd',1,'${role_view-profile}','view-profile','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','cd57200f-a5ba-466e-9d3a-443c2dd2befd',NULL),
('eecd4dca-3fdd-4807-bce2-ded00825d24e','30f8905f-9059-4f77-8555-ccb582f4dab8',1,'${role_view-identity-providers}','view-identity-providers','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','30f8905f-9059-4f77-8555-ccb582f4dab8',NULL),
('f7943b89-4bc9-4090-88b7-aec2a1e23b3a','30f8905f-9059-4f77-8555-ccb582f4dab8',1,'${role_view-users}','view-users','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','30f8905f-9059-4f77-8555-ccb582f4dab8',NULL),
('f9655e39-fa85-4446-a8e5-9291aae2f129','30f8905f-9059-4f77-8555-ccb582f4dab8',1,'${role_manage-realm}','manage-realm','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','30f8905f-9059-4f77-8555-ccb582f4dab8',NULL);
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
('yz3vu','26.2.5',1795086760);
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
  `VERSION` int(11) DEFAULT 0,
  PRIMARY KEY (`USER_SESSION_ID`,`CLIENT_ID`,`CLIENT_STORAGE_PROVIDER`,`EXTERNAL_CLIENT_ID`,`OFFLINE_FLAG`)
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
  `BROKER_SESSION_ID` text DEFAULT NULL,
  `VERSION` int(11) DEFAULT 0,
  PRIMARY KEY (`USER_SESSION_ID`,`OFFLINE_FLAG`),
  KEY `IDX_OFFLINE_USS_BY_USER` (`USER_ID`,`REALM_ID`,`OFFLINE_FLAG`),
  KEY `IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH` (`REALM_ID`,`OFFLINE_FLAG`,`LAST_SESSION_REFRESH`),
  KEY `IDX_OFFLINE_USS_BY_BROKER_SESSION_ID` (`BROKER_SESSION_ID`(255),`REALM_ID`)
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
-- Table structure for table `ORG`
--

DROP TABLE IF EXISTS `ORG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `ORG` (
  `ID` varchar(255) NOT NULL,
  `ENABLED` tinyint(1) NOT NULL,
  `REALM_ID` varchar(255) NOT NULL,
  `GROUP_ID` varchar(255) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `DESCRIPTION` text DEFAULT NULL,
  `ALIAS` varchar(255) NOT NULL,
  `REDIRECT_URL` text DEFAULT NULL,
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK_ORG_NAME` (`REALM_ID`,`NAME`),
  UNIQUE KEY `UK_ORG_GROUP` (`GROUP_ID`),
  UNIQUE KEY `UK_ORG_ALIAS` (`REALM_ID`,`ALIAS`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `ORG`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `ORG` WRITE;
/*!40000 ALTER TABLE `ORG` DISABLE KEYS */;
/*!40000 ALTER TABLE `ORG` ENABLE KEYS */;
UNLOCK TABLES;
COMMIT;
SET AUTOCOMMIT=@OLD_AUTOCOMMIT;

--
-- Table structure for table `ORG_DOMAIN`
--

DROP TABLE IF EXISTS `ORG_DOMAIN`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `ORG_DOMAIN` (
  `ID` varchar(36) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `VERIFIED` tinyint(1) NOT NULL,
  `ORG_ID` varchar(255) NOT NULL,
  PRIMARY KEY (`ID`,`NAME`),
  KEY `IDX_ORG_DOMAIN_ORG_ID` (`ORG_ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `ORG_DOMAIN`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `ORG_DOMAIN` WRITE;
/*!40000 ALTER TABLE `ORG_DOMAIN` DISABLE KEYS */;
/*!40000 ALTER TABLE `ORG_DOMAIN` ENABLE KEYS */;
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
('0b195209-59bb-484e-9f08-1099ce9601b9','role list','saml','saml-role-list-mapper',NULL,'fbf809c6-af29-4508-a019-ed8280603aa7'),
('0cc3b608-f63c-4f48-9234-d886dff106de','address','openid-connect','oidc-address-mapper',NULL,'a55752fc-db39-413e-86a7-153956383338'),
('20c85841-f4fa-495c-9d95-bbc7269733e2','family name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'90a71231-132d-4306-b6dc-a368df31dcf9'),
('26e4a222-902f-40ce-8d7e-f419e58e8fb0','birthdate','openid-connect','oidc-usermodel-attribute-mapper',NULL,'90a71231-132d-4306-b6dc-a368df31dcf9'),
('3199b5a0-364f-48cf-96de-02d1d0337cdb','locale','openid-connect','oidc-usermodel-attribute-mapper',NULL,'90a71231-132d-4306-b6dc-a368df31dcf9'),
('3d3b1d37-4e98-413b-9bc5-35cba88e7e58','organization','openid-connect','oidc-organization-membership-mapper',NULL,'712020ee-6bab-40c1-9ded-73ad6c15e3d4'),
('43cc8949-72ef-4a5f-a2ce-b293ead90c18','locale','openid-connect','oidc-usermodel-attribute-mapper','29d4fd0f-865e-46a6-bf02-2ccfdfbbba41',NULL),
('466971e4-be64-4d51-abe8-361cf02aaad7','website','openid-connect','oidc-usermodel-attribute-mapper',NULL,'90a71231-132d-4306-b6dc-a368df31dcf9'),
('488bb59c-9f57-4687-a7d9-8a48b9143737','profile','openid-connect','oidc-usermodel-attribute-mapper',NULL,'90a71231-132d-4306-b6dc-a368df31dcf9'),
('5c7156b3-408c-4a68-8b1a-15e2cf567c01','phone number','openid-connect','oidc-usermodel-attribute-mapper',NULL,'1eb90651-efc7-4196-95d1-1cd88eee5e9d'),
('6042a931-2091-4359-858a-d37f57b07cf5','audience resolve','openid-connect','oidc-audience-resolve-mapper',NULL,'4e9975a4-3432-4d39-847c-44c7be4a8f91'),
('61284374-eedb-4b15-92a2-113bd2faaa5e','realm roles','openid-connect','oidc-usermodel-realm-role-mapper',NULL,'4e9975a4-3432-4d39-847c-44c7be4a8f91'),
('708790f9-6922-4db7-957e-fd863c469133','full name','openid-connect','oidc-full-name-mapper',NULL,'90a71231-132d-4306-b6dc-a368df31dcf9'),
('7297944b-2419-4c82-b15c-977bdc7cf868','username','openid-connect','oidc-usermodel-attribute-mapper',NULL,'90a71231-132d-4306-b6dc-a368df31dcf9'),
('913772e0-7692-4b13-bd1a-ea312eb8c9d9','gender','openid-connect','oidc-usermodel-attribute-mapper',NULL,'90a71231-132d-4306-b6dc-a368df31dcf9'),
('949c8647-5aad-4754-94a1-0d1676bb355a','email verified','openid-connect','oidc-usermodel-property-mapper',NULL,'3feb2a51-493f-4f24-8b6f-8c2658a5c8bd'),
('9722e0d8-440a-45a4-8f45-9d6da80194d1','upn','openid-connect','oidc-usermodel-attribute-mapper',NULL,'acb9b5b8-afa0-469f-ad1f-1059dd95517d'),
('a6ad0e82-d7fe-41f0-a6fd-cc877ee4235d','Client IP Address','openid-connect','oidc-usersessionmodel-note-mapper',NULL,'e0fe28e7-cc7e-4166-a4e6-a6732e2e3c34'),
('a7047ba1-2625-4154-8305-de91fc36954d','audience resolve','openid-connect','oidc-audience-resolve-mapper','f4689207-c3db-4232-bcdd-9b47c9af379f',NULL),
('ab2deb17-325e-4c43-96e1-dd664738f13e','auth_time','openid-connect','oidc-usersessionmodel-note-mapper',NULL,'e9b381ee-ee08-4c57-9121-a95a271c8661'),
('b18470c1-6a1c-43ae-9adf-6b51d9bee81f','sub','openid-connect','oidc-sub-mapper',NULL,'e9b381ee-ee08-4c57-9121-a95a271c8661'),
('b572d314-06ab-4701-801a-9afbb972b44b','client roles','openid-connect','oidc-usermodel-client-role-mapper',NULL,'4e9975a4-3432-4d39-847c-44c7be4a8f91'),
('b5827175-b0cd-44f1-9f60-ae90eaf11b1a','Client Host','openid-connect','oidc-usersessionmodel-note-mapper',NULL,'e0fe28e7-cc7e-4166-a4e6-a6732e2e3c34'),
('b92fcf73-2fbf-4831-9836-ecf886abd6e1','Client ID','openid-connect','oidc-usersessionmodel-note-mapper',NULL,'e0fe28e7-cc7e-4166-a4e6-a6732e2e3c34'),
('baedc939-f752-4186-a792-348041e24563','updated at','openid-connect','oidc-usermodel-attribute-mapper',NULL,'90a71231-132d-4306-b6dc-a368df31dcf9'),
('c17a6c80-065f-46b5-aaf1-73301aaf8829','groups','openid-connect','oidc-usermodel-realm-role-mapper',NULL,'acb9b5b8-afa0-469f-ad1f-1059dd95517d'),
('c18f0331-763e-498b-b7a5-96f00451bef6','picture','openid-connect','oidc-usermodel-attribute-mapper',NULL,'90a71231-132d-4306-b6dc-a368df31dcf9'),
('c753ed0b-bebf-4528-a6dd-dfab5bf9a24a','nickname','openid-connect','oidc-usermodel-attribute-mapper',NULL,'90a71231-132d-4306-b6dc-a368df31dcf9'),
('c7ce07e5-a4ef-4399-9131-bf59c619a735','acr loa level','openid-connect','oidc-acr-mapper',NULL,'dc7b6a28-eb3d-41bd-8d1d-62c6715a5da5'),
('c8e1fb9e-6fc5-46a6-9ae2-3b0ed0f72b82','given name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'90a71231-132d-4306-b6dc-a368df31dcf9'),
('cb6e1344-f406-4884-882a-ce8c72ac9940','allowed web origins','openid-connect','oidc-allowed-origins-mapper',NULL,'93bbfa1e-c0b1-4357-89cc-cd924633c2ab'),
('cdbb79ab-e7da-428b-8861-a62636c28be0','middle name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'90a71231-132d-4306-b6dc-a368df31dcf9'),
('de7ef8e8-6ab1-4236-b15d-3fe7eb24dd07','phone number verified','openid-connect','oidc-usermodel-attribute-mapper',NULL,'1eb90651-efc7-4196-95d1-1cd88eee5e9d'),
('e0a42fc6-d7e8-4012-83b9-2f457e884d65','email','openid-connect','oidc-usermodel-attribute-mapper',NULL,'3feb2a51-493f-4f24-8b6f-8c2658a5c8bd'),
('e6e80760-e0ec-4bd1-9b9c-369e0b0b5980','zoneinfo','openid-connect','oidc-usermodel-attribute-mapper',NULL,'90a71231-132d-4306-b6dc-a368df31dcf9'),
('f47f3a81-4e4c-45a5-b129-2d233dcfa050','organization','saml','saml-organization-membership-mapper',NULL,'5d500397-f4f0-4d00-8d3e-f743a4bdd8ca');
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
('0b195209-59bb-484e-9f08-1099ce9601b9','Role','attribute.name'),
('0b195209-59bb-484e-9f08-1099ce9601b9','Basic','attribute.nameformat'),
('0b195209-59bb-484e-9f08-1099ce9601b9','false','single'),
('0cc3b608-f63c-4f48-9234-d886dff106de','true','access.token.claim'),
('0cc3b608-f63c-4f48-9234-d886dff106de','true','id.token.claim'),
('0cc3b608-f63c-4f48-9234-d886dff106de','true','introspection.token.claim'),
('0cc3b608-f63c-4f48-9234-d886dff106de','country','user.attribute.country'),
('0cc3b608-f63c-4f48-9234-d886dff106de','formatted','user.attribute.formatted'),
('0cc3b608-f63c-4f48-9234-d886dff106de','locality','user.attribute.locality'),
('0cc3b608-f63c-4f48-9234-d886dff106de','postal_code','user.attribute.postal_code'),
('0cc3b608-f63c-4f48-9234-d886dff106de','region','user.attribute.region'),
('0cc3b608-f63c-4f48-9234-d886dff106de','street','user.attribute.street'),
('0cc3b608-f63c-4f48-9234-d886dff106de','true','userinfo.token.claim'),
('20c85841-f4fa-495c-9d95-bbc7269733e2','true','access.token.claim'),
('20c85841-f4fa-495c-9d95-bbc7269733e2','family_name','claim.name'),
('20c85841-f4fa-495c-9d95-bbc7269733e2','true','id.token.claim'),
('20c85841-f4fa-495c-9d95-bbc7269733e2','true','introspection.token.claim'),
('20c85841-f4fa-495c-9d95-bbc7269733e2','String','jsonType.label'),
('20c85841-f4fa-495c-9d95-bbc7269733e2','lastName','user.attribute'),
('20c85841-f4fa-495c-9d95-bbc7269733e2','true','userinfo.token.claim'),
('26e4a222-902f-40ce-8d7e-f419e58e8fb0','true','access.token.claim'),
('26e4a222-902f-40ce-8d7e-f419e58e8fb0','birthdate','claim.name'),
('26e4a222-902f-40ce-8d7e-f419e58e8fb0','true','id.token.claim'),
('26e4a222-902f-40ce-8d7e-f419e58e8fb0','true','introspection.token.claim'),
('26e4a222-902f-40ce-8d7e-f419e58e8fb0','String','jsonType.label'),
('26e4a222-902f-40ce-8d7e-f419e58e8fb0','birthdate','user.attribute'),
('26e4a222-902f-40ce-8d7e-f419e58e8fb0','true','userinfo.token.claim'),
('3199b5a0-364f-48cf-96de-02d1d0337cdb','true','access.token.claim'),
('3199b5a0-364f-48cf-96de-02d1d0337cdb','locale','claim.name'),
('3199b5a0-364f-48cf-96de-02d1d0337cdb','true','id.token.claim'),
('3199b5a0-364f-48cf-96de-02d1d0337cdb','true','introspection.token.claim'),
('3199b5a0-364f-48cf-96de-02d1d0337cdb','String','jsonType.label'),
('3199b5a0-364f-48cf-96de-02d1d0337cdb','locale','user.attribute'),
('3199b5a0-364f-48cf-96de-02d1d0337cdb','true','userinfo.token.claim'),
('3d3b1d37-4e98-413b-9bc5-35cba88e7e58','true','access.token.claim'),
('3d3b1d37-4e98-413b-9bc5-35cba88e7e58','organization','claim.name'),
('3d3b1d37-4e98-413b-9bc5-35cba88e7e58','true','id.token.claim'),
('3d3b1d37-4e98-413b-9bc5-35cba88e7e58','true','introspection.token.claim'),
('3d3b1d37-4e98-413b-9bc5-35cba88e7e58','String','jsonType.label'),
('3d3b1d37-4e98-413b-9bc5-35cba88e7e58','true','multivalued'),
('43cc8949-72ef-4a5f-a2ce-b293ead90c18','true','access.token.claim'),
('43cc8949-72ef-4a5f-a2ce-b293ead90c18','locale','claim.name'),
('43cc8949-72ef-4a5f-a2ce-b293ead90c18','true','id.token.claim'),
('43cc8949-72ef-4a5f-a2ce-b293ead90c18','true','introspection.token.claim'),
('43cc8949-72ef-4a5f-a2ce-b293ead90c18','String','jsonType.label'),
('43cc8949-72ef-4a5f-a2ce-b293ead90c18','locale','user.attribute'),
('43cc8949-72ef-4a5f-a2ce-b293ead90c18','true','userinfo.token.claim'),
('466971e4-be64-4d51-abe8-361cf02aaad7','true','access.token.claim'),
('466971e4-be64-4d51-abe8-361cf02aaad7','website','claim.name'),
('466971e4-be64-4d51-abe8-361cf02aaad7','true','id.token.claim'),
('466971e4-be64-4d51-abe8-361cf02aaad7','true','introspection.token.claim'),
('466971e4-be64-4d51-abe8-361cf02aaad7','String','jsonType.label'),
('466971e4-be64-4d51-abe8-361cf02aaad7','website','user.attribute'),
('466971e4-be64-4d51-abe8-361cf02aaad7','true','userinfo.token.claim'),
('488bb59c-9f57-4687-a7d9-8a48b9143737','true','access.token.claim'),
('488bb59c-9f57-4687-a7d9-8a48b9143737','profile','claim.name'),
('488bb59c-9f57-4687-a7d9-8a48b9143737','true','id.token.claim'),
('488bb59c-9f57-4687-a7d9-8a48b9143737','true','introspection.token.claim'),
('488bb59c-9f57-4687-a7d9-8a48b9143737','String','jsonType.label'),
('488bb59c-9f57-4687-a7d9-8a48b9143737','profile','user.attribute'),
('488bb59c-9f57-4687-a7d9-8a48b9143737','true','userinfo.token.claim'),
('5c7156b3-408c-4a68-8b1a-15e2cf567c01','true','access.token.claim'),
('5c7156b3-408c-4a68-8b1a-15e2cf567c01','phone_number','claim.name'),
('5c7156b3-408c-4a68-8b1a-15e2cf567c01','true','id.token.claim'),
('5c7156b3-408c-4a68-8b1a-15e2cf567c01','true','introspection.token.claim'),
('5c7156b3-408c-4a68-8b1a-15e2cf567c01','String','jsonType.label'),
('5c7156b3-408c-4a68-8b1a-15e2cf567c01','phoneNumber','user.attribute'),
('5c7156b3-408c-4a68-8b1a-15e2cf567c01','true','userinfo.token.claim'),
('6042a931-2091-4359-858a-d37f57b07cf5','true','access.token.claim'),
('6042a931-2091-4359-858a-d37f57b07cf5','true','introspection.token.claim'),
('61284374-eedb-4b15-92a2-113bd2faaa5e','true','access.token.claim'),
('61284374-eedb-4b15-92a2-113bd2faaa5e','realm_access.roles','claim.name'),
('61284374-eedb-4b15-92a2-113bd2faaa5e','true','introspection.token.claim'),
('61284374-eedb-4b15-92a2-113bd2faaa5e','String','jsonType.label'),
('61284374-eedb-4b15-92a2-113bd2faaa5e','true','multivalued'),
('61284374-eedb-4b15-92a2-113bd2faaa5e','foo','user.attribute'),
('708790f9-6922-4db7-957e-fd863c469133','true','access.token.claim'),
('708790f9-6922-4db7-957e-fd863c469133','true','id.token.claim'),
('708790f9-6922-4db7-957e-fd863c469133','true','introspection.token.claim'),
('708790f9-6922-4db7-957e-fd863c469133','true','userinfo.token.claim'),
('7297944b-2419-4c82-b15c-977bdc7cf868','true','access.token.claim'),
('7297944b-2419-4c82-b15c-977bdc7cf868','preferred_username','claim.name'),
('7297944b-2419-4c82-b15c-977bdc7cf868','true','id.token.claim'),
('7297944b-2419-4c82-b15c-977bdc7cf868','true','introspection.token.claim'),
('7297944b-2419-4c82-b15c-977bdc7cf868','String','jsonType.label'),
('7297944b-2419-4c82-b15c-977bdc7cf868','username','user.attribute'),
('7297944b-2419-4c82-b15c-977bdc7cf868','true','userinfo.token.claim'),
('913772e0-7692-4b13-bd1a-ea312eb8c9d9','true','access.token.claim'),
('913772e0-7692-4b13-bd1a-ea312eb8c9d9','gender','claim.name'),
('913772e0-7692-4b13-bd1a-ea312eb8c9d9','true','id.token.claim'),
('913772e0-7692-4b13-bd1a-ea312eb8c9d9','true','introspection.token.claim'),
('913772e0-7692-4b13-bd1a-ea312eb8c9d9','String','jsonType.label'),
('913772e0-7692-4b13-bd1a-ea312eb8c9d9','gender','user.attribute'),
('913772e0-7692-4b13-bd1a-ea312eb8c9d9','true','userinfo.token.claim'),
('949c8647-5aad-4754-94a1-0d1676bb355a','true','access.token.claim'),
('949c8647-5aad-4754-94a1-0d1676bb355a','email_verified','claim.name'),
('949c8647-5aad-4754-94a1-0d1676bb355a','true','id.token.claim'),
('949c8647-5aad-4754-94a1-0d1676bb355a','true','introspection.token.claim'),
('949c8647-5aad-4754-94a1-0d1676bb355a','boolean','jsonType.label'),
('949c8647-5aad-4754-94a1-0d1676bb355a','emailVerified','user.attribute'),
('949c8647-5aad-4754-94a1-0d1676bb355a','true','userinfo.token.claim'),
('9722e0d8-440a-45a4-8f45-9d6da80194d1','true','access.token.claim'),
('9722e0d8-440a-45a4-8f45-9d6da80194d1','upn','claim.name'),
('9722e0d8-440a-45a4-8f45-9d6da80194d1','true','id.token.claim'),
('9722e0d8-440a-45a4-8f45-9d6da80194d1','true','introspection.token.claim'),
('9722e0d8-440a-45a4-8f45-9d6da80194d1','String','jsonType.label'),
('9722e0d8-440a-45a4-8f45-9d6da80194d1','username','user.attribute'),
('9722e0d8-440a-45a4-8f45-9d6da80194d1','true','userinfo.token.claim'),
('a6ad0e82-d7fe-41f0-a6fd-cc877ee4235d','true','access.token.claim'),
('a6ad0e82-d7fe-41f0-a6fd-cc877ee4235d','clientAddress','claim.name'),
('a6ad0e82-d7fe-41f0-a6fd-cc877ee4235d','true','id.token.claim'),
('a6ad0e82-d7fe-41f0-a6fd-cc877ee4235d','true','introspection.token.claim'),
('a6ad0e82-d7fe-41f0-a6fd-cc877ee4235d','String','jsonType.label'),
('a6ad0e82-d7fe-41f0-a6fd-cc877ee4235d','clientAddress','user.session.note'),
('ab2deb17-325e-4c43-96e1-dd664738f13e','true','access.token.claim'),
('ab2deb17-325e-4c43-96e1-dd664738f13e','auth_time','claim.name'),
('ab2deb17-325e-4c43-96e1-dd664738f13e','true','id.token.claim'),
('ab2deb17-325e-4c43-96e1-dd664738f13e','true','introspection.token.claim'),
('ab2deb17-325e-4c43-96e1-dd664738f13e','long','jsonType.label'),
('ab2deb17-325e-4c43-96e1-dd664738f13e','AUTH_TIME','user.session.note'),
('b18470c1-6a1c-43ae-9adf-6b51d9bee81f','true','access.token.claim'),
('b18470c1-6a1c-43ae-9adf-6b51d9bee81f','true','introspection.token.claim'),
('b572d314-06ab-4701-801a-9afbb972b44b','true','access.token.claim'),
('b572d314-06ab-4701-801a-9afbb972b44b','resource_access.${client_id}.roles','claim.name'),
('b572d314-06ab-4701-801a-9afbb972b44b','true','introspection.token.claim'),
('b572d314-06ab-4701-801a-9afbb972b44b','String','jsonType.label'),
('b572d314-06ab-4701-801a-9afbb972b44b','true','multivalued'),
('b572d314-06ab-4701-801a-9afbb972b44b','foo','user.attribute'),
('b5827175-b0cd-44f1-9f60-ae90eaf11b1a','true','access.token.claim'),
('b5827175-b0cd-44f1-9f60-ae90eaf11b1a','clientHost','claim.name'),
('b5827175-b0cd-44f1-9f60-ae90eaf11b1a','true','id.token.claim'),
('b5827175-b0cd-44f1-9f60-ae90eaf11b1a','true','introspection.token.claim'),
('b5827175-b0cd-44f1-9f60-ae90eaf11b1a','String','jsonType.label'),
('b5827175-b0cd-44f1-9f60-ae90eaf11b1a','clientHost','user.session.note'),
('b92fcf73-2fbf-4831-9836-ecf886abd6e1','true','access.token.claim'),
('b92fcf73-2fbf-4831-9836-ecf886abd6e1','client_id','claim.name'),
('b92fcf73-2fbf-4831-9836-ecf886abd6e1','true','id.token.claim'),
('b92fcf73-2fbf-4831-9836-ecf886abd6e1','true','introspection.token.claim'),
('b92fcf73-2fbf-4831-9836-ecf886abd6e1','String','jsonType.label'),
('b92fcf73-2fbf-4831-9836-ecf886abd6e1','client_id','user.session.note'),
('baedc939-f752-4186-a792-348041e24563','true','access.token.claim'),
('baedc939-f752-4186-a792-348041e24563','updated_at','claim.name'),
('baedc939-f752-4186-a792-348041e24563','true','id.token.claim'),
('baedc939-f752-4186-a792-348041e24563','true','introspection.token.claim'),
('baedc939-f752-4186-a792-348041e24563','long','jsonType.label'),
('baedc939-f752-4186-a792-348041e24563','updatedAt','user.attribute'),
('baedc939-f752-4186-a792-348041e24563','true','userinfo.token.claim'),
('c17a6c80-065f-46b5-aaf1-73301aaf8829','true','access.token.claim'),
('c17a6c80-065f-46b5-aaf1-73301aaf8829','groups','claim.name'),
('c17a6c80-065f-46b5-aaf1-73301aaf8829','true','id.token.claim'),
('c17a6c80-065f-46b5-aaf1-73301aaf8829','true','introspection.token.claim'),
('c17a6c80-065f-46b5-aaf1-73301aaf8829','String','jsonType.label'),
('c17a6c80-065f-46b5-aaf1-73301aaf8829','true','multivalued'),
('c17a6c80-065f-46b5-aaf1-73301aaf8829','foo','user.attribute'),
('c18f0331-763e-498b-b7a5-96f00451bef6','true','access.token.claim'),
('c18f0331-763e-498b-b7a5-96f00451bef6','picture','claim.name'),
('c18f0331-763e-498b-b7a5-96f00451bef6','true','id.token.claim'),
('c18f0331-763e-498b-b7a5-96f00451bef6','true','introspection.token.claim'),
('c18f0331-763e-498b-b7a5-96f00451bef6','String','jsonType.label'),
('c18f0331-763e-498b-b7a5-96f00451bef6','picture','user.attribute'),
('c18f0331-763e-498b-b7a5-96f00451bef6','true','userinfo.token.claim'),
('c753ed0b-bebf-4528-a6dd-dfab5bf9a24a','true','access.token.claim'),
('c753ed0b-bebf-4528-a6dd-dfab5bf9a24a','nickname','claim.name'),
('c753ed0b-bebf-4528-a6dd-dfab5bf9a24a','true','id.token.claim'),
('c753ed0b-bebf-4528-a6dd-dfab5bf9a24a','true','introspection.token.claim'),
('c753ed0b-bebf-4528-a6dd-dfab5bf9a24a','String','jsonType.label'),
('c753ed0b-bebf-4528-a6dd-dfab5bf9a24a','nickname','user.attribute'),
('c753ed0b-bebf-4528-a6dd-dfab5bf9a24a','true','userinfo.token.claim'),
('c7ce07e5-a4ef-4399-9131-bf59c619a735','true','access.token.claim'),
('c7ce07e5-a4ef-4399-9131-bf59c619a735','true','id.token.claim'),
('c7ce07e5-a4ef-4399-9131-bf59c619a735','true','introspection.token.claim'),
('c8e1fb9e-6fc5-46a6-9ae2-3b0ed0f72b82','true','access.token.claim'),
('c8e1fb9e-6fc5-46a6-9ae2-3b0ed0f72b82','given_name','claim.name'),
('c8e1fb9e-6fc5-46a6-9ae2-3b0ed0f72b82','true','id.token.claim'),
('c8e1fb9e-6fc5-46a6-9ae2-3b0ed0f72b82','true','introspection.token.claim'),
('c8e1fb9e-6fc5-46a6-9ae2-3b0ed0f72b82','String','jsonType.label'),
('c8e1fb9e-6fc5-46a6-9ae2-3b0ed0f72b82','firstName','user.attribute'),
('c8e1fb9e-6fc5-46a6-9ae2-3b0ed0f72b82','true','userinfo.token.claim'),
('cb6e1344-f406-4884-882a-ce8c72ac9940','true','access.token.claim'),
('cb6e1344-f406-4884-882a-ce8c72ac9940','true','introspection.token.claim'),
('cdbb79ab-e7da-428b-8861-a62636c28be0','true','access.token.claim'),
('cdbb79ab-e7da-428b-8861-a62636c28be0','middle_name','claim.name'),
('cdbb79ab-e7da-428b-8861-a62636c28be0','true','id.token.claim'),
('cdbb79ab-e7da-428b-8861-a62636c28be0','true','introspection.token.claim'),
('cdbb79ab-e7da-428b-8861-a62636c28be0','String','jsonType.label'),
('cdbb79ab-e7da-428b-8861-a62636c28be0','middleName','user.attribute'),
('cdbb79ab-e7da-428b-8861-a62636c28be0','true','userinfo.token.claim'),
('de7ef8e8-6ab1-4236-b15d-3fe7eb24dd07','true','access.token.claim'),
('de7ef8e8-6ab1-4236-b15d-3fe7eb24dd07','phone_number_verified','claim.name'),
('de7ef8e8-6ab1-4236-b15d-3fe7eb24dd07','true','id.token.claim'),
('de7ef8e8-6ab1-4236-b15d-3fe7eb24dd07','true','introspection.token.claim'),
('de7ef8e8-6ab1-4236-b15d-3fe7eb24dd07','boolean','jsonType.label'),
('de7ef8e8-6ab1-4236-b15d-3fe7eb24dd07','phoneNumberVerified','user.attribute'),
('de7ef8e8-6ab1-4236-b15d-3fe7eb24dd07','true','userinfo.token.claim'),
('e0a42fc6-d7e8-4012-83b9-2f457e884d65','true','access.token.claim'),
('e0a42fc6-d7e8-4012-83b9-2f457e884d65','email','claim.name'),
('e0a42fc6-d7e8-4012-83b9-2f457e884d65','true','id.token.claim'),
('e0a42fc6-d7e8-4012-83b9-2f457e884d65','true','introspection.token.claim'),
('e0a42fc6-d7e8-4012-83b9-2f457e884d65','String','jsonType.label'),
('e0a42fc6-d7e8-4012-83b9-2f457e884d65','email','user.attribute'),
('e0a42fc6-d7e8-4012-83b9-2f457e884d65','true','userinfo.token.claim'),
('e6e80760-e0ec-4bd1-9b9c-369e0b0b5980','true','access.token.claim'),
('e6e80760-e0ec-4bd1-9b9c-369e0b0b5980','zoneinfo','claim.name'),
('e6e80760-e0ec-4bd1-9b9c-369e0b0b5980','true','id.token.claim'),
('e6e80760-e0ec-4bd1-9b9c-369e0b0b5980','true','introspection.token.claim'),
('e6e80760-e0ec-4bd1-9b9c-369e0b0b5980','String','jsonType.label'),
('e6e80760-e0ec-4bd1-9b9c-369e0b0b5980','zoneinfo','user.attribute'),
('e6e80760-e0ec-4bd1-9b9c-369e0b0b5980','true','userinfo.token.claim');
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
  `ENABLED` tinyint(1) NOT NULL DEFAULT 0,
  `EVENTS_ENABLED` tinyint(1) NOT NULL DEFAULT 0,
  `EVENTS_EXPIRATION` bigint(20) DEFAULT NULL,
  `LOGIN_THEME` varchar(255) DEFAULT NULL,
  `NAME` varchar(255) DEFAULT NULL,
  `NOT_BEFORE` int(11) DEFAULT NULL,
  `PASSWORD_POLICY` text DEFAULT NULL,
  `REGISTRATION_ALLOWED` tinyint(1) NOT NULL DEFAULT 0,
  `REMEMBER_ME` tinyint(1) NOT NULL DEFAULT 0,
  `RESET_PASSWORD_ALLOWED` tinyint(1) NOT NULL DEFAULT 0,
  `SOCIAL` tinyint(1) NOT NULL DEFAULT 0,
  `SSL_REQUIRED` varchar(255) DEFAULT NULL,
  `SSO_IDLE_TIMEOUT` int(11) DEFAULT NULL,
  `SSO_MAX_LIFESPAN` int(11) DEFAULT NULL,
  `UPDATE_PROFILE_ON_SOC_LOGIN` tinyint(1) NOT NULL DEFAULT 0,
  `VERIFY_EMAIL` tinyint(1) NOT NULL DEFAULT 0,
  `MASTER_ADMIN_CLIENT` varchar(36) DEFAULT NULL,
  `LOGIN_LIFESPAN` int(11) DEFAULT NULL,
  `INTERNATIONALIZATION_ENABLED` tinyint(1) NOT NULL DEFAULT 0,
  `DEFAULT_LOCALE` varchar(255) DEFAULT NULL,
  `REG_EMAIL_AS_USERNAME` tinyint(1) NOT NULL DEFAULT 0,
  `ADMIN_EVENTS_ENABLED` tinyint(1) NOT NULL DEFAULT 0,
  `ADMIN_EVENTS_DETAILS_ENABLED` tinyint(1) NOT NULL DEFAULT 0,
  `EDIT_USERNAME_ALLOWED` tinyint(1) NOT NULL DEFAULT 0,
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
  `REVOKE_REFRESH_TOKEN` tinyint(1) NOT NULL DEFAULT 0,
  `ACCESS_TOKEN_LIFE_IMPLICIT` int(11) DEFAULT 0,
  `LOGIN_WITH_EMAIL_ALLOWED` tinyint(1) NOT NULL DEFAULT 1,
  `DUPLICATE_EMAILS_ALLOWED` tinyint(1) NOT NULL DEFAULT 0,
  `DOCKER_AUTH_FLOW` varchar(36) DEFAULT NULL,
  `REFRESH_TOKEN_MAX_REUSE` int(11) DEFAULT 0,
  `ALLOW_USER_MANAGED_ACCESS` tinyint(1) NOT NULL DEFAULT 0,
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
('79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',60,300,60,NULL,NULL,NULL,1,0,0,NULL,'master',0,NULL,0,0,0,0,'EXTERNAL',1800,36000,0,0,'30f8905f-9059-4f77-8555-ccb582f4dab8',1800,0,NULL,0,0,0,0,0,1,30,6,'HmacSHA1','totp','2df7c04e-6579-496e-b657-446a2fe7cdc4','26905ec4-7b00-4f5c-b4a6-e24edeaf695f','07a44386-617a-4943-8aee-720f470b3a74','ac07200b-7441-4b68-b283-4975fbc1c820','ee96d8fd-cb23-421e-9c7a-33257f1f62cc',2592000,0,900,1,0,'d47eb0f6-aeb6-461f-bdc2-f5e7ddccd197',0,0,0,0,'bbd589e4-a735-4404-bf3a-2c63450ddaa2');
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
('_browser_header.contentSecurityPolicy','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','frame-src \'self\'; frame-ancestors \'self\'; object-src \'none\';'),
('_browser_header.contentSecurityPolicyReportOnly','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',''),
('_browser_header.referrerPolicy','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','no-referrer'),
('_browser_header.strictTransportSecurity','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','max-age=31536000; includeSubDomains'),
('_browser_header.xContentTypeOptions','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','nosniff'),
('_browser_header.xFrameOptions','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','SAMEORIGIN'),
('_browser_header.xRobotsTag','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','none'),
('bruteForceProtected','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','false'),
('bruteForceStrategy','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','MULTIPLE'),
('defaultSignatureAlgorithm','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','RS256'),
('displayName','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','Keycloak'),
('displayNameHtml','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','<div class=\"kc-logo-text\"><span>Keycloak</span></div>'),
('failureFactor','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','30'),
('firstBrokerLoginFlowId','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','83887762-4ef6-49c2-92c1-90d697de11f1'),
('maxDeltaTimeSeconds','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','43200'),
('maxFailureWaitSeconds','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','900'),
('maxTemporaryLockouts','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','0'),
('minimumQuickLoginWaitSeconds','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','60'),
('offlineSessionMaxLifespan','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','5184000'),
('offlineSessionMaxLifespanEnabled','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','false'),
('permanentLockout','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','false'),
('quickLoginCheckMilliSeconds','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','1000'),
('realmReusableOtpCode','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','false'),
('waitIncrementSeconds','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','60');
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
('79b0d54d-f1a8-460e-8d18-bb9f8b7c055d','jboss-logging');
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
  `INPUT` tinyint(1) NOT NULL DEFAULT 0,
  `SECRET` tinyint(1) NOT NULL DEFAULT 0,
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
('password','password',1,1,'79b0d54d-f1a8-460e-8d18-bb9f8b7c055d');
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
('29d4fd0f-865e-46a6-bf02-2ccfdfbbba41','/admin/master/console/*'),
('cd57200f-a5ba-466e-9d3a-443c2dd2befd','/realms/master/account/*'),
('f4689207-c3db-4232-bcdd-9b47c9af379f','/realms/master/account/*');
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
  `ENABLED` tinyint(1) NOT NULL DEFAULT 0,
  `DEFAULT_ACTION` tinyint(1) NOT NULL DEFAULT 0,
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
('202d7052-d97e-442f-b51f-b729f5ba1463','UPDATE_PROFILE','Update Profile','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',1,0,'UPDATE_PROFILE',40),
('29758def-70f8-43d8-87a3-d8915e997346','delete_credential','Delete Credential','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',1,0,'delete_credential',100),
('5d7fdb78-e7c6-41d1-8dc7-ec638902014b','TERMS_AND_CONDITIONS','Terms and Conditions','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',0,0,'TERMS_AND_CONDITIONS',20),
('6a240b4d-1353-4311-a285-e86b8774555b','UPDATE_PASSWORD','Update Password','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',1,0,'UPDATE_PASSWORD',30),
('78a3a70b-136a-4a16-aea1-ab0f5b0494fe','VERIFY_PROFILE','Verify Profile','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',1,0,'VERIFY_PROFILE',90),
('a6f65507-f74f-4887-ae88-5977361989d0','VERIFY_EMAIL','Verify Email','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',1,0,'VERIFY_EMAIL',50),
('a95b17a9-82fb-420d-8d2f-224c67494a87','webauthn-register-passwordless','Webauthn Register Passwordless','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',1,0,'webauthn-register-passwordless',80),
('cb9d7e55-b1a6-423a-b9ba-e416a341923e','webauthn-register','Webauthn Register','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',1,0,'webauthn-register',70),
('cf6c47f6-797e-44b7-abdf-4fe5dafcf564','delete_account','Delete Account','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',0,0,'delete_account',60),
('de13322c-62f8-454b-b228-a6f151c112f4','update_user_locale','Update User Locale','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',1,0,'update_user_locale',1000),
('ec00d7a0-6110-4009-a482-de090c84ae8a','CONFIGURE_TOTP','Configure OTP','79b0d54d-f1a8-460e-8d18-bb9f8b7c055d',1,0,'CONFIGURE_TOTP',10);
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
  `ALLOW_RS_REMOTE_MGMT` tinyint(1) NOT NULL DEFAULT 0,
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
  KEY `IDX_PERM_TICKET_REQUESTER` (`REQUESTER`),
  KEY `IDX_PERM_TICKET_OWNER` (`OWNER`),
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
  `OWNER_MANAGED_ACCESS` tinyint(1) NOT NULL DEFAULT 0,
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
-- Table structure for table `REVOKED_TOKEN`
--

DROP TABLE IF EXISTS `REVOKED_TOKEN`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `REVOKED_TOKEN` (
  `ID` varchar(255) NOT NULL,
  `EXPIRE` bigint(20) NOT NULL,
  PRIMARY KEY (`ID`),
  KEY `IDX_REV_TOKEN_ON_EXPIRE` (`EXPIRE`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `REVOKED_TOKEN`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `REVOKED_TOKEN` WRITE;
/*!40000 ALTER TABLE `REVOKED_TOKEN` DISABLE KEYS */;
/*!40000 ALTER TABLE `REVOKED_TOKEN` ENABLE KEYS */;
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
('f4689207-c3db-4232-bcdd-9b47c9af379f','43108f49-80af-48e4-bce3-d15a9ac4d491'),
('f4689207-c3db-4232-bcdd-9b47c9af379f','7b896a61-00d5-47a9-839c-7e80ed9475c0');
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
-- Table structure for table `SERVER_CONFIG`
--

DROP TABLE IF EXISTS `SERVER_CONFIG`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `SERVER_CONFIG` (
  `SERVER_CONFIG_KEY` varchar(255) NOT NULL,
  `VALUE` longtext NOT NULL,
  `VERSION` int(11) DEFAULT 0,
  PRIMARY KEY (`SERVER_CONFIG_KEY`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `SERVER_CONFIG`
--

SET @OLD_AUTOCOMMIT=@@AUTOCOMMIT, @@AUTOCOMMIT=0;
LOCK TABLES `SERVER_CONFIG` WRITE;
/*!40000 ALTER TABLE `SERVER_CONFIG` DISABLE KEYS */;
INSERT INTO `SERVER_CONFIG` VALUES
('crt_jgroups','{\"prvKey\":\"MIIEowIBAAKCAQEAuLHaBtsVY5/3o6DZoFjRZcrOtOqhQJCVdDDWT7zYzKBWUHmj6tOgBZ8WtYYlKSmBd2vyUMvboZT4DqCyeWaX3y6PMbiVBuMtEC5VMo/n7yTIyKzRPLuCC/ERqwBp7B933rnE1pw5BsFLing9qPN94WqLF4iOSwXIT7CCo9bS73Q2NAHEHXwKDPfWclyXxlegY26gPdpNz5KHZGEWdSBgCefwMAbWVxfnFwzJWIcEwbz9YFuZLVhiXQmUPvRQMt3bQoNCKupH4x1iuYvLa0FZk0Fl4IhHyY4/gMd4/5/w7pgxdqyk4tgW4kezEc7z3shNSUfYK9YTq1Zhh1bQ2tiYKQIDAQABAoIBAADBtcd2aVGFq8GPXKTkCEOW/57NIUj+7qXRt2cPOoIoHAJrZSkGoe6z9qdau9c91Mp09kKveyBf2F5S+Tg3G+MtsSd+fpnPH3WkAvRYk5Yuu+Xak2bgy8kZvT1KnKR7goW2lCBe9nrZGuKf2HzTNo5QXe6EQDT9epMdAYQDUszpVqzviVjMu6QBqmqkwqxpWS8XzDrrxKbcrOEAr4zW2wj9bv3QFs9EKuyeENnTg/y7iIKrYF79Ae4fj8ZkaVIV09UzmXVe+ocPG5+1d2kvG2ZxHS6tl1enMtOM+oPyjqzFVYy/jIqNzb69/KsqEVnPuPA5PMB+O75TS7JzF8tTeoECgYEA+gZdAzNyKJjqX9YUWswbPyzUPBrZHzXzzu85tDagnWodjtUbK/uNYoH/HkjjypBxnboiLnkO+yQLsU34HOHoLWWg028INrsNZS8/adHP3OJXnPgW2sYv8oK8Ky8izQuXBSpRCB/XF6lZx/I8WQaKnwM2cORqBtjg0HFVrdvuAYkCgYEAvRvNe3gGmbd0gjvQwVenExY0EIBxnoF41GogqMZ0cExk2ylDvgqFF54e3EQ0VCz8AYqupuZ1VuOqjpr/VaS4vJ0ReboJQUUDa9Z85I38IhEymt03uQ5LQFwk++N9BgRd1AaphNPWSJgNd5y5roFoWP3qVeW1PWRMjBW6WWtZWaECgYAKIAPYQ1cWKcskAmlkm+tmjYwyuuucBfVPpgRyNdwfQ9Lam+qzx0YcfSM1uMHwzBStzIHh2+ktZnJKxduMX+GlJP50UYTFoqGSPW2V/XcrfMcLhkh2p5v9eCnindAM+bEt9l69s3xkaulF3ZtwB4HJmrmzrKxWhqXkCxLrLYLf8QKBgAdNopLpIMAhAKPi8X32B6LKEbqtazXm5Ca37oj2GRsZKC/6mP4m49r0pVZ2X9r8XcMlevdBITj40+Zr//5rvSKzojAkSiU2KBqrDum4vgsGxQCMGJHSBn/2zwrXT0XDN2hv1W4mzDjDfomnCNi/cKs3KyykEWrMi9RBJpA7gBjhAoGBAPaLsEy7E9GNYHmBIlXsBRDwSOm53h/INXBirdCSAb3JrICwOzS7KYRaLZI7/0bNfk/XjfStwBToOR5pe4eKy/WDKAbn7q1tG5Q6yefFWnzSY9InERIAfvRarLzp4kBquGluEbQrYe/sZBx8g/j8Slsm7GuBjinkPAH1rjqWtYD7\",\"pubKey\":\"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuLHaBtsVY5/3o6DZoFjRZcrOtOqhQJCVdDDWT7zYzKBWUHmj6tOgBZ8WtYYlKSmBd2vyUMvboZT4DqCyeWaX3y6PMbiVBuMtEC5VMo/n7yTIyKzRPLuCC/ERqwBp7B933rnE1pw5BsFLing9qPN94WqLF4iOSwXIT7CCo9bS73Q2NAHEHXwKDPfWclyXxlegY26gPdpNz5KHZGEWdSBgCefwMAbWVxfnFwzJWIcEwbz9YFuZLVhiXQmUPvRQMt3bQoNCKupH4x1iuYvLa0FZk0Fl4IhHyY4/gMd4/5/w7pgxdqyk4tgW4kezEc7z3shNSUfYK9YTq1Zhh1bQ2tiYKQIDAQAB\",\"crt\":\"MIICnTCCAYUCBgGh84I0tjANBgkqhkiG9w0BAQsFADASMRAwDgYDVQQDDAdqZ3JvdXBzMB4XDTI2MTExOTExMTA1OVoXDTI3MDExODExMTIzOFowEjEQMA4GA1UEAwwHamdyb3VwczCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALix2gbbFWOf96Og2aBY0WXKzrTqoUCQlXQw1k+82MygVlB5o+rToAWfFrWGJSkpgXdr8lDL26GU+A6gsnlml98ujzG4lQbjLRAuVTKP5+8kyMis0Ty7ggvxEasAaewfd965xNacOQbBS4p4PajzfeFqixeIjksFyE+wgqPW0u90NjQBxB18Cgz31nJcl8ZXoGNuoD3aTc+Sh2RhFnUgYAnn8DAG1lcX5xcMyViHBMG8/WBbmS1YYl0JlD70UDLd20KDQirqR+MdYrmLy2tBWZNBZeCIR8mOP4DHeP+f8O6YMXaspOLYFuJHsxHO897ITUlH2CvWE6tWYYdW0NrYmCkCAwEAATANBgkqhkiG9w0BAQsFAAOCAQEAaPLnFAK6aO1BCW7FYLiGu2UDzetyOu/rE2ri3Erqe/B9DGJ2F4IhugwFW3pNtXLAwTZNtebKZJ3kXH4q31G52gFLUn4E0w07ITKWSRNDL0+i5eP/1hZjPI9D2GwjD/zQNLEjh03qmC1dMfTqJxpEJjYfuXYu7rJK6POhZukLaIgDNAM2p3hrFD2nbZSPCHEhK24drh1E6IOfXocjq2yAxzfGPvFDytldaBoWGPuEwdPKQwBd/ai0Yb0uk5UI14cfQu9qQAT7YJfPSWoB/rXZe3bYp2bMPCZjun0ZCFG+MyL6fEdQx//wACQW4qBztTYkTg4ardBcYIaIK5X+/fgpNg==\",\"alias\":\"02b2be2f-bf4b-4e88-93ed-b5de1b7cdd85\",\"generatedMillis\":1795086759154}',0);
/*!40000 ALTER TABLE `SERVER_CONFIG` ENABLE KEYS */;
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
  UNIQUE KEY `UK_LOCAL_CONSENT` (`CLIENT_ID`,`USER_ID`),
  UNIQUE KEY `UK_EXTERNAL_CONSENT` (`CLIENT_STORAGE_PROVIDER`,`EXTERNAL_CLIENT_ID`,`USER_ID`),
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
  KEY `IDX_USCONSENT_SCOPE_ID` (`SCOPE_ID`),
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
  `EMAIL_VERIFIED` tinyint(1) NOT NULL DEFAULT 0,
  `ENABLED` tinyint(1) NOT NULL DEFAULT 0,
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
  `MEMBERSHIP_TYPE` varchar(255) NOT NULL,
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
('29d4fd0f-865e-46a6-bf02-2ccfdfbbba41','+');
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

-- Dump completed on 2026-11-19 11:12:43
