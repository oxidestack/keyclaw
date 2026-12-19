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
('00d0f0d5-f5eb-4306-b240-df36dc25877b',NULL,'idp-create-user-if-unique','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','bb88cd38-e519-48c4-9117-509838635803',2,10,0,NULL,'3cc9d149-cd37-4795-a5da-adf13a09e9ac'),
('04d8e3d3-3b0f-436e-a4aa-e9bd5a5eddba',NULL,'registration-page-form','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','3523ae71-775c-422a-888e-7b576cb32525',0,10,1,'7d161561-4d91-4dbd-9be4-7e074afb4b67',NULL),
('06eb1eca-104b-4146-97b5-d917eaf5e311',NULL,'registration-user-creation','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','7d161561-4d91-4dbd-9be4-7e074afb4b67',0,20,0,NULL,NULL),
('08188941-4227-4296-8a2f-dd9b01c5f25c',NULL,'registration-terms-and-conditions','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','7d161561-4d91-4dbd-9be4-7e074afb4b67',3,70,0,NULL,NULL),
('1583ce3e-5679-4f42-938d-170a9bbe5e83',NULL,'direct-grant-validate-password','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','66e70738-5fd0-4e4c-88f2-ab8e8f45b211',0,20,0,NULL,NULL),
('1a18dc52-eedf-48ab-920a-76cc6f765942',NULL,'auth-otp-form','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','d862dfdf-5b9c-4070-b689-6b7fd8cd690b',0,20,0,NULL,NULL),
('1eb33ec9-217d-47df-8a5d-561afcdaea5c',NULL,'idp-review-profile','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','fe06b69e-e569-40f6-9f6a-266d72e4bd5f',0,10,0,NULL,'725defa8-5165-49ed-a784-7083142b35bb'),
('1f570bf9-2c5a-4652-bde3-b5af80f37ffa',NULL,'reset-password','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','742c72e1-78e5-4a8c-b029-a636393e6bc2',0,30,0,NULL,NULL),
('285ebda7-18e2-42d3-91cd-365d25e84631',NULL,NULL,'27e09499-db61-4b0e-9a2e-0af4dbdc35c5','fe06b69e-e569-40f6-9f6a-266d72e4bd5f',0,20,1,'bb88cd38-e519-48c4-9117-509838635803',NULL),
('292b4415-e37a-45af-9493-6c5df246c4fd',NULL,'direct-grant-validate-username','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','66e70738-5fd0-4e4c-88f2-ab8e8f45b211',0,10,0,NULL,NULL),
('2c2ddfcc-b809-47d0-9a41-ea5d17897c99',NULL,'http-basic-authenticator','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','0110434f-4f8c-4cf5-bb45-d39b19461517',0,10,0,NULL,NULL),
('30cc811f-cfc4-4fb9-9f9b-66f4ed2afefd',NULL,'registration-recaptcha-action','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','7d161561-4d91-4dbd-9be4-7e074afb4b67',3,60,0,NULL,NULL),
('37088bf6-7ec0-48a7-85ab-a172b52d4ecd',NULL,'registration-password-action','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','7d161561-4d91-4dbd-9be4-7e074afb4b67',0,50,0,NULL,NULL),
('43aaae59-e18c-4236-808d-d4afd01b414d',NULL,'docker-http-basic-authenticator','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','95c70f88-95a7-45ee-bfb7-aff2b00dd15b',0,10,0,NULL,NULL),
('43b5d85f-f4ed-4add-9009-3a45801dfb6b',NULL,'auth-username-password-form','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','91427cd8-802b-4f3c-bacf-967965df71ec',0,10,0,NULL,NULL),
('4ad56fe0-36b1-42f4-adf0-b89fd5c723f3',NULL,'conditional-user-configured','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','8793ff3a-9c27-45b7-b9d2-863be4bb232a',0,10,0,NULL,NULL),
('4fcc7872-64e1-49bf-8ae5-b771cbaea418',NULL,NULL,'27e09499-db61-4b0e-9a2e-0af4dbdc35c5','dbcfabce-136c-4ee3-93c3-1538db5bad2d',0,20,1,'1495d319-4226-46f7-9c02-d9910c3c176c',NULL),
('5a7b641e-5bb5-487f-91b0-29e0c2c491ba',NULL,'direct-grant-validate-otp','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','d976cdcd-8893-44dd-8ffd-7fe3e41ca47e',0,20,0,NULL,NULL),
('5d7f56e0-8ca0-4461-99b2-789edb391b47',NULL,'client-secret-jwt','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','d70327c3-ea95-4575-ae2d-4ca2232cfe32',2,30,0,NULL,NULL),
('639b4102-c035-47d1-82c0-19202a51f23b',NULL,'idp-email-verification','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','1495d319-4226-46f7-9c02-d9910c3c176c',2,10,0,NULL,NULL),
('88987b29-5451-4146-b712-31327243619e',NULL,'reset-credentials-choose-user','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','742c72e1-78e5-4a8c-b029-a636393e6bc2',0,10,0,NULL,NULL),
('8c05369f-4a45-4d6f-a0b3-c56f72c7a6b6',NULL,'client-x509','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','d70327c3-ea95-4575-ae2d-4ca2232cfe32',2,40,0,NULL,NULL),
('a1ffad2b-2d2f-465d-8833-b861d9a17f47',NULL,NULL,'27e09499-db61-4b0e-9a2e-0af4dbdc35c5','91427cd8-802b-4f3c-bacf-967965df71ec',1,20,1,'8793ff3a-9c27-45b7-b9d2-863be4bb232a',NULL),
('a4030b9b-b706-4946-bc32-98da83732d27',NULL,NULL,'27e09499-db61-4b0e-9a2e-0af4dbdc35c5','955a5f89-c53b-47b8-8656-2acf56425407',2,30,1,'91427cd8-802b-4f3c-bacf-967965df71ec',NULL),
('ad898b7e-8fc3-495b-ab3b-bcd36d4c77f6',NULL,'auth-spnego','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','955a5f89-c53b-47b8-8656-2acf56425407',3,20,0,NULL,NULL),
('af6ac9b1-89e0-4ca9-8ed4-4d180370f676',NULL,'idp-confirm-link','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','dbcfabce-136c-4ee3-93c3-1538db5bad2d',0,10,0,NULL,NULL),
('b2b750b5-2053-4fe1-9774-d977b8bab3df',NULL,'idp-username-password-form','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','aff3c177-f19c-4c4f-a340-0cc55966c0c4',0,10,0,NULL,NULL),
('b9aa09f4-ccc6-49cb-935d-9585770a2634',NULL,'reset-credential-email','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','742c72e1-78e5-4a8c-b029-a636393e6bc2',0,20,0,NULL,NULL),
('ba92d2a3-048d-4ab5-a811-c22178a098a6',NULL,NULL,'27e09499-db61-4b0e-9a2e-0af4dbdc35c5','1495d319-4226-46f7-9c02-d9910c3c176c',2,20,1,'aff3c177-f19c-4c4f-a340-0cc55966c0c4',NULL),
('baaf5b14-c216-470b-9c7a-5eac15f60321',NULL,'client-jwt','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','d70327c3-ea95-4575-ae2d-4ca2232cfe32',2,20,0,NULL,NULL),
('bacfc935-6c85-49bb-86fb-78f1c8953524',NULL,NULL,'27e09499-db61-4b0e-9a2e-0af4dbdc35c5','aff3c177-f19c-4c4f-a340-0cc55966c0c4',1,20,1,'d862dfdf-5b9c-4070-b689-6b7fd8cd690b',NULL),
('bd669b43-9c03-4e29-927d-6562917401ce',NULL,'client-secret','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','d70327c3-ea95-4575-ae2d-4ca2232cfe32',2,10,0,NULL,NULL),
('bdad1d0c-07fb-4052-9f79-6f7ec7a03ebe',NULL,'conditional-user-configured','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','d862dfdf-5b9c-4070-b689-6b7fd8cd690b',0,10,0,NULL,NULL),
('bfdfd58a-f400-43a9-a766-23d5e9008beb',NULL,NULL,'27e09499-db61-4b0e-9a2e-0af4dbdc35c5','742c72e1-78e5-4a8c-b029-a636393e6bc2',1,40,1,'47acad62-16fc-4342-bb9f-74c25f7f3a28',NULL),
('d1b0cfcb-cce0-4507-9e6b-b11fe915bf5f',NULL,'reset-otp','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','47acad62-16fc-4342-bb9f-74c25f7f3a28',0,20,0,NULL,NULL),
('d6488ee5-d391-40a2-9339-023d11217554',NULL,'conditional-user-configured','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','d976cdcd-8893-44dd-8ffd-7fe3e41ca47e',0,10,0,NULL,NULL),
('dfdf6ff4-0bfb-47ce-b40a-f65a347e5ecc',NULL,'identity-provider-redirector','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','955a5f89-c53b-47b8-8656-2acf56425407',2,25,0,NULL,NULL),
('e19c0cfd-3641-42bc-b5d9-d3e389a6c14a',NULL,'auth-otp-form','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','8793ff3a-9c27-45b7-b9d2-863be4bb232a',0,20,0,NULL,NULL),
('e21cac0c-f70a-4d4d-b651-97cbcc24a42c',NULL,NULL,'27e09499-db61-4b0e-9a2e-0af4dbdc35c5','bb88cd38-e519-48c4-9117-509838635803',2,20,1,'dbcfabce-136c-4ee3-93c3-1538db5bad2d',NULL),
('e44a55e6-7398-4ecd-a460-c996bb4661f3',NULL,'auth-cookie','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','955a5f89-c53b-47b8-8656-2acf56425407',2,10,0,NULL,NULL),
('e81065ce-9dee-4756-b14f-19db9f76344b',NULL,NULL,'27e09499-db61-4b0e-9a2e-0af4dbdc35c5','66e70738-5fd0-4e4c-88f2-ab8e8f45b211',1,30,1,'d976cdcd-8893-44dd-8ffd-7fe3e41ca47e',NULL),
('eec8e198-c8c3-4170-a22b-cea1f253c0eb',NULL,'conditional-user-configured','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','47acad62-16fc-4342-bb9f-74c25f7f3a28',0,10,0,NULL,NULL);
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
('0110434f-4f8c-4cf5-bb45-d39b19461517','saml ecp','SAML ECP Profile Authentication Flow','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','basic-flow',1,1),
('1495d319-4226-46f7-9c02-d9910c3c176c','Account verification options','Method with which to verity the existing account','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','basic-flow',0,1),
('3523ae71-775c-422a-888e-7b576cb32525','registration','registration flow','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','basic-flow',1,1),
('47acad62-16fc-4342-bb9f-74c25f7f3a28','Reset - Conditional OTP','Flow to determine if the OTP should be reset or not. Set to REQUIRED to force.','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','basic-flow',0,1),
('66e70738-5fd0-4e4c-88f2-ab8e8f45b211','direct grant','OpenID Connect Resource Owner Grant','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','basic-flow',1,1),
('742c72e1-78e5-4a8c-b029-a636393e6bc2','reset credentials','Reset credentials for a user if they forgot their password or something','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','basic-flow',1,1),
('7d161561-4d91-4dbd-9be4-7e074afb4b67','registration form','registration form','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','form-flow',0,1),
('8793ff3a-9c27-45b7-b9d2-863be4bb232a','Browser - Conditional OTP','Flow to determine if the OTP is required for the authentication','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','basic-flow',0,1),
('91427cd8-802b-4f3c-bacf-967965df71ec','forms','Username, password, otp and other auth forms.','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','basic-flow',0,1),
('955a5f89-c53b-47b8-8656-2acf56425407','browser','browser based authentication','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','basic-flow',1,1),
('95c70f88-95a7-45ee-bfb7-aff2b00dd15b','docker auth','Used by Docker clients to authenticate against the IDP','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','basic-flow',1,1),
('aff3c177-f19c-4c4f-a340-0cc55966c0c4','Verify Existing Account by Re-authentication','Reauthentication of existing account','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','basic-flow',0,1),
('bb88cd38-e519-48c4-9117-509838635803','User creation or linking','Flow for the existing/non-existing user alternatives','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','basic-flow',0,1),
('d70327c3-ea95-4575-ae2d-4ca2232cfe32','clients','Base authentication for clients','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','client-flow',1,1),
('d862dfdf-5b9c-4070-b689-6b7fd8cd690b','First broker login - Conditional OTP','Flow to determine if the OTP is required for the authentication','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','basic-flow',0,1),
('d976cdcd-8893-44dd-8ffd-7fe3e41ca47e','Direct Grant - Conditional OTP','Flow to determine if the OTP is required for the authentication','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','basic-flow',0,1),
('dbcfabce-136c-4ee3-93c3-1538db5bad2d','Handle Existing Account','Handle what to do if there is existing account with same email/username like authenticated identity provider','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','basic-flow',0,1),
('fe06b69e-e569-40f6-9f6a-266d72e4bd5f','first broker login','Actions taken after first broker login with identity provider account, which is not yet linked to any Keycloak account','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','basic-flow',1,1);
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
('3cc9d149-cd37-4795-a5da-adf13a09e9ac','create unique user config','27e09499-db61-4b0e-9a2e-0af4dbdc35c5'),
('725defa8-5165-49ed-a784-7083142b35bb','review profile config','27e09499-db61-4b0e-9a2e-0af4dbdc35c5');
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
('3cc9d149-cd37-4795-a5da-adf13a09e9ac','false','require.password.update.after.registration'),
('725defa8-5165-49ed-a784-7083142b35bb','missing','update.profile.on.first.login');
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
('456be61d-1c84-4f70-90ec-f6ad0426f232',1,0,'admin-cli',0,1,NULL,NULL,0,NULL,0,'27e09499-db61-4b0e-9a2e-0af4dbdc35c5','openid-connect',0,0,0,'${client_admin-cli}',0,'client-secret',NULL,NULL,NULL,0,0,1,0),
('4651fd10-c8df-4ad4-af85-631a4e15c50f',1,0,'master-realm',0,0,NULL,NULL,1,NULL,0,'27e09499-db61-4b0e-9a2e-0af4dbdc35c5',NULL,0,0,0,'master Realm',0,'client-secret',NULL,NULL,NULL,1,0,0,0),
('593e4634-8173-47ba-bf9c-966656b54011',1,0,'account-console',0,1,NULL,'/realms/master/account/',0,NULL,0,'27e09499-db61-4b0e-9a2e-0af4dbdc35c5','openid-connect',0,0,0,'${client_account-console}',0,'client-secret','${authBaseUrl}',NULL,NULL,1,0,0,0),
('aac0c657-f3c7-4847-bf0a-c13935bb7714',1,0,'security-admin-console',0,1,NULL,'/admin/master/console/',0,NULL,0,'27e09499-db61-4b0e-9a2e-0af4dbdc35c5','openid-connect',0,0,0,'${client_security-admin-console}',0,'client-secret','${authAdminUrl}',NULL,NULL,1,0,0,0),
('ac100b4e-8d3e-439b-89cd-d2e7d73275d3',1,0,'broker',0,0,NULL,NULL,1,NULL,0,'27e09499-db61-4b0e-9a2e-0af4dbdc35c5','openid-connect',0,0,0,'${client_broker}',0,'client-secret',NULL,NULL,NULL,1,0,0,0),
('ed011fe3-555a-4bd0-b782-dd4cf68e2e2c',1,0,'account',0,1,NULL,'/realms/master/account/',0,NULL,0,'27e09499-db61-4b0e-9a2e-0af4dbdc35c5','openid-connect',0,0,0,'${client_account}',0,'client-secret','${authBaseUrl}',NULL,NULL,1,0,0,0);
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
('593e4634-8173-47ba-bf9c-966656b54011','pkce.code.challenge.method','S256'),
('593e4634-8173-47ba-bf9c-966656b54011','post.logout.redirect.uris','+'),
('aac0c657-f3c7-4847-bf0a-c13935bb7714','pkce.code.challenge.method','S256'),
('aac0c657-f3c7-4847-bf0a-c13935bb7714','post.logout.redirect.uris','+'),
('ed011fe3-555a-4bd0-b782-dd4cf68e2e2c','post.logout.redirect.uris','+');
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
('0f7cabb3-3053-4de5-a8f3-ce33d3a82574','phone','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','OpenID Connect built-in scope: phone','openid-connect'),
('25232dfa-7781-4a09-8500-6bb2cae95f81','profile','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','OpenID Connect built-in scope: profile','openid-connect'),
('2df1fb41-6153-429c-9af4-cbde495b0cf5','role_list','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','SAML role list','saml'),
('37dd13d5-b4a2-419b-ad63-f062e2c19eec','offline_access','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','OpenID Connect built-in scope: offline_access','openid-connect'),
('73dd26eb-7762-42e9-8843-d88f165ab858','roles','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','OpenID Connect scope for add user roles to the access token','openid-connect'),
('7c8426cc-6059-4db1-bc58-ab4f2af256d7','email','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','OpenID Connect built-in scope: email','openid-connect'),
('8382920d-d6c2-4422-9907-a172cec2fde9','microprofile-jwt','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','Microprofile - JWT built-in scope','openid-connect'),
('962577c6-c50d-4214-bfa3-42190f3b6249','web-origins','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','OpenID Connect scope for add allowed web origins to the access token','openid-connect'),
('c18f243b-dee5-4c06-aa0f-b3bbaf5a706b','acr','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','OpenID Connect scope for add acr (authentication context class reference) to the token','openid-connect'),
('d848e83f-013f-43ff-99bb-553913489361','address','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','OpenID Connect built-in scope: address','openid-connect'),
('e3954eb9-6c63-4e7f-93ec-8c32c56230af','basic','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','OpenID Connect scope for add all basic claims to the token','openid-connect');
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
('0f7cabb3-3053-4de5-a8f3-ce33d3a82574','${phoneScopeConsentText}','consent.screen.text'),
('0f7cabb3-3053-4de5-a8f3-ce33d3a82574','true','display.on.consent.screen'),
('0f7cabb3-3053-4de5-a8f3-ce33d3a82574','true','include.in.token.scope'),
('25232dfa-7781-4a09-8500-6bb2cae95f81','${profileScopeConsentText}','consent.screen.text'),
('25232dfa-7781-4a09-8500-6bb2cae95f81','true','display.on.consent.screen'),
('25232dfa-7781-4a09-8500-6bb2cae95f81','true','include.in.token.scope'),
('2df1fb41-6153-429c-9af4-cbde495b0cf5','${samlRoleListScopeConsentText}','consent.screen.text'),
('2df1fb41-6153-429c-9af4-cbde495b0cf5','true','display.on.consent.screen'),
('37dd13d5-b4a2-419b-ad63-f062e2c19eec','${offlineAccessScopeConsentText}','consent.screen.text'),
('37dd13d5-b4a2-419b-ad63-f062e2c19eec','true','display.on.consent.screen'),
('73dd26eb-7762-42e9-8843-d88f165ab858','${rolesScopeConsentText}','consent.screen.text'),
('73dd26eb-7762-42e9-8843-d88f165ab858','true','display.on.consent.screen'),
('73dd26eb-7762-42e9-8843-d88f165ab858','false','include.in.token.scope'),
('7c8426cc-6059-4db1-bc58-ab4f2af256d7','${emailScopeConsentText}','consent.screen.text'),
('7c8426cc-6059-4db1-bc58-ab4f2af256d7','true','display.on.consent.screen'),
('7c8426cc-6059-4db1-bc58-ab4f2af256d7','true','include.in.token.scope'),
('8382920d-d6c2-4422-9907-a172cec2fde9','false','display.on.consent.screen'),
('8382920d-d6c2-4422-9907-a172cec2fde9','true','include.in.token.scope'),
('962577c6-c50d-4214-bfa3-42190f3b6249','','consent.screen.text'),
('962577c6-c50d-4214-bfa3-42190f3b6249','false','display.on.consent.screen'),
('962577c6-c50d-4214-bfa3-42190f3b6249','false','include.in.token.scope'),
('c18f243b-dee5-4c06-aa0f-b3bbaf5a706b','false','display.on.consent.screen'),
('c18f243b-dee5-4c06-aa0f-b3bbaf5a706b','false','include.in.token.scope'),
('d848e83f-013f-43ff-99bb-553913489361','${addressScopeConsentText}','consent.screen.text'),
('d848e83f-013f-43ff-99bb-553913489361','true','display.on.consent.screen'),
('d848e83f-013f-43ff-99bb-553913489361','true','include.in.token.scope'),
('e3954eb9-6c63-4e7f-93ec-8c32c56230af','false','display.on.consent.screen'),
('e3954eb9-6c63-4e7f-93ec-8c32c56230af','false','include.in.token.scope');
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
('456be61d-1c84-4f70-90ec-f6ad0426f232','0f7cabb3-3053-4de5-a8f3-ce33d3a82574',0),
('456be61d-1c84-4f70-90ec-f6ad0426f232','25232dfa-7781-4a09-8500-6bb2cae95f81',1),
('456be61d-1c84-4f70-90ec-f6ad0426f232','37dd13d5-b4a2-419b-ad63-f062e2c19eec',0),
('456be61d-1c84-4f70-90ec-f6ad0426f232','73dd26eb-7762-42e9-8843-d88f165ab858',1),
('456be61d-1c84-4f70-90ec-f6ad0426f232','7c8426cc-6059-4db1-bc58-ab4f2af256d7',1),
('456be61d-1c84-4f70-90ec-f6ad0426f232','8382920d-d6c2-4422-9907-a172cec2fde9',0),
('456be61d-1c84-4f70-90ec-f6ad0426f232','962577c6-c50d-4214-bfa3-42190f3b6249',1),
('456be61d-1c84-4f70-90ec-f6ad0426f232','c18f243b-dee5-4c06-aa0f-b3bbaf5a706b',1),
('456be61d-1c84-4f70-90ec-f6ad0426f232','d848e83f-013f-43ff-99bb-553913489361',0),
('456be61d-1c84-4f70-90ec-f6ad0426f232','e3954eb9-6c63-4e7f-93ec-8c32c56230af',1),
('4651fd10-c8df-4ad4-af85-631a4e15c50f','0f7cabb3-3053-4de5-a8f3-ce33d3a82574',0),
('4651fd10-c8df-4ad4-af85-631a4e15c50f','25232dfa-7781-4a09-8500-6bb2cae95f81',1),
('4651fd10-c8df-4ad4-af85-631a4e15c50f','37dd13d5-b4a2-419b-ad63-f062e2c19eec',0),
('4651fd10-c8df-4ad4-af85-631a4e15c50f','73dd26eb-7762-42e9-8843-d88f165ab858',1),
('4651fd10-c8df-4ad4-af85-631a4e15c50f','7c8426cc-6059-4db1-bc58-ab4f2af256d7',1),
('4651fd10-c8df-4ad4-af85-631a4e15c50f','8382920d-d6c2-4422-9907-a172cec2fde9',0),
('4651fd10-c8df-4ad4-af85-631a4e15c50f','962577c6-c50d-4214-bfa3-42190f3b6249',1),
('4651fd10-c8df-4ad4-af85-631a4e15c50f','c18f243b-dee5-4c06-aa0f-b3bbaf5a706b',1),
('4651fd10-c8df-4ad4-af85-631a4e15c50f','d848e83f-013f-43ff-99bb-553913489361',0),
('4651fd10-c8df-4ad4-af85-631a4e15c50f','e3954eb9-6c63-4e7f-93ec-8c32c56230af',1),
('593e4634-8173-47ba-bf9c-966656b54011','0f7cabb3-3053-4de5-a8f3-ce33d3a82574',0),
('593e4634-8173-47ba-bf9c-966656b54011','25232dfa-7781-4a09-8500-6bb2cae95f81',1),
('593e4634-8173-47ba-bf9c-966656b54011','37dd13d5-b4a2-419b-ad63-f062e2c19eec',0),
('593e4634-8173-47ba-bf9c-966656b54011','73dd26eb-7762-42e9-8843-d88f165ab858',1),
('593e4634-8173-47ba-bf9c-966656b54011','7c8426cc-6059-4db1-bc58-ab4f2af256d7',1),
('593e4634-8173-47ba-bf9c-966656b54011','8382920d-d6c2-4422-9907-a172cec2fde9',0),
('593e4634-8173-47ba-bf9c-966656b54011','962577c6-c50d-4214-bfa3-42190f3b6249',1),
('593e4634-8173-47ba-bf9c-966656b54011','c18f243b-dee5-4c06-aa0f-b3bbaf5a706b',1),
('593e4634-8173-47ba-bf9c-966656b54011','d848e83f-013f-43ff-99bb-553913489361',0),
('593e4634-8173-47ba-bf9c-966656b54011','e3954eb9-6c63-4e7f-93ec-8c32c56230af',1),
('aac0c657-f3c7-4847-bf0a-c13935bb7714','0f7cabb3-3053-4de5-a8f3-ce33d3a82574',0),
('aac0c657-f3c7-4847-bf0a-c13935bb7714','25232dfa-7781-4a09-8500-6bb2cae95f81',1),
('aac0c657-f3c7-4847-bf0a-c13935bb7714','37dd13d5-b4a2-419b-ad63-f062e2c19eec',0),
('aac0c657-f3c7-4847-bf0a-c13935bb7714','73dd26eb-7762-42e9-8843-d88f165ab858',1),
('aac0c657-f3c7-4847-bf0a-c13935bb7714','7c8426cc-6059-4db1-bc58-ab4f2af256d7',1),
('aac0c657-f3c7-4847-bf0a-c13935bb7714','8382920d-d6c2-4422-9907-a172cec2fde9',0),
('aac0c657-f3c7-4847-bf0a-c13935bb7714','962577c6-c50d-4214-bfa3-42190f3b6249',1),
('aac0c657-f3c7-4847-bf0a-c13935bb7714','c18f243b-dee5-4c06-aa0f-b3bbaf5a706b',1),
('aac0c657-f3c7-4847-bf0a-c13935bb7714','d848e83f-013f-43ff-99bb-553913489361',0),
('aac0c657-f3c7-4847-bf0a-c13935bb7714','e3954eb9-6c63-4e7f-93ec-8c32c56230af',1),
('ac100b4e-8d3e-439b-89cd-d2e7d73275d3','0f7cabb3-3053-4de5-a8f3-ce33d3a82574',0),
('ac100b4e-8d3e-439b-89cd-d2e7d73275d3','25232dfa-7781-4a09-8500-6bb2cae95f81',1),
('ac100b4e-8d3e-439b-89cd-d2e7d73275d3','37dd13d5-b4a2-419b-ad63-f062e2c19eec',0),
('ac100b4e-8d3e-439b-89cd-d2e7d73275d3','73dd26eb-7762-42e9-8843-d88f165ab858',1),
('ac100b4e-8d3e-439b-89cd-d2e7d73275d3','7c8426cc-6059-4db1-bc58-ab4f2af256d7',1),
('ac100b4e-8d3e-439b-89cd-d2e7d73275d3','8382920d-d6c2-4422-9907-a172cec2fde9',0),
('ac100b4e-8d3e-439b-89cd-d2e7d73275d3','962577c6-c50d-4214-bfa3-42190f3b6249',1),
('ac100b4e-8d3e-439b-89cd-d2e7d73275d3','c18f243b-dee5-4c06-aa0f-b3bbaf5a706b',1),
('ac100b4e-8d3e-439b-89cd-d2e7d73275d3','d848e83f-013f-43ff-99bb-553913489361',0),
('ac100b4e-8d3e-439b-89cd-d2e7d73275d3','e3954eb9-6c63-4e7f-93ec-8c32c56230af',1),
('ed011fe3-555a-4bd0-b782-dd4cf68e2e2c','0f7cabb3-3053-4de5-a8f3-ce33d3a82574',0),
('ed011fe3-555a-4bd0-b782-dd4cf68e2e2c','25232dfa-7781-4a09-8500-6bb2cae95f81',1),
('ed011fe3-555a-4bd0-b782-dd4cf68e2e2c','37dd13d5-b4a2-419b-ad63-f062e2c19eec',0),
('ed011fe3-555a-4bd0-b782-dd4cf68e2e2c','73dd26eb-7762-42e9-8843-d88f165ab858',1),
('ed011fe3-555a-4bd0-b782-dd4cf68e2e2c','7c8426cc-6059-4db1-bc58-ab4f2af256d7',1),
('ed011fe3-555a-4bd0-b782-dd4cf68e2e2c','8382920d-d6c2-4422-9907-a172cec2fde9',0),
('ed011fe3-555a-4bd0-b782-dd4cf68e2e2c','962577c6-c50d-4214-bfa3-42190f3b6249',1),
('ed011fe3-555a-4bd0-b782-dd4cf68e2e2c','c18f243b-dee5-4c06-aa0f-b3bbaf5a706b',1),
('ed011fe3-555a-4bd0-b782-dd4cf68e2e2c','d848e83f-013f-43ff-99bb-553913489361',0),
('ed011fe3-555a-4bd0-b782-dd4cf68e2e2c','e3954eb9-6c63-4e7f-93ec-8c32c56230af',1);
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
('37dd13d5-b4a2-419b-ad63-f062e2c19eec','72ff22e3-e67e-4773-a7ad-34ca01572319');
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
('11495879-fd14-479f-931c-1d49775545f1','Allowed Client Scopes','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','allowed-client-templates','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','anonymous'),
('1c50e619-c559-47cc-ba36-fd998c39f3de','Consent Required','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','consent-required','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','anonymous'),
('1dc09077-2065-4ca3-a90f-ec4c25a28945','rsa-generated','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','rsa-generated','org.keycloak.keys.KeyProvider','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',NULL),
('328ed1d4-714c-44b5-be08-e95c5769debc','aes-generated','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','aes-generated','org.keycloak.keys.KeyProvider','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',NULL),
('4902ad0f-bdbe-49d7-b3f3-b91dffadfd6d','Max Clients Limit','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','max-clients','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','anonymous'),
('497d29b9-ad3e-4843-ab5e-a3ef095fb894','Allowed Protocol Mapper Types','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','allowed-protocol-mappers','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','anonymous'),
('4cb783c7-ef50-47d4-a532-c860e5839a42','Allowed Client Scopes','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','allowed-client-templates','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','authenticated'),
('906825b2-acd2-4669-8269-fe4037a2eb28','Allowed Protocol Mapper Types','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','allowed-protocol-mappers','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','authenticated'),
('9832f24d-2c78-492e-a303-4740e8cc68d6','rsa-enc-generated','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','rsa-enc-generated','org.keycloak.keys.KeyProvider','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',NULL),
('998bc552-eb35-4c16-ac22-c41374d309db','Full Scope Disabled','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','scope','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','anonymous'),
('df0799b2-63e3-4d90-ae77-3c7214ba0ac5','Trusted Hosts','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','trusted-hosts','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','anonymous'),
('e6c82955-1a1a-4254-8fd7-b0e586587184',NULL,'27e09499-db61-4b0e-9a2e-0af4dbdc35c5','declarative-user-profile','org.keycloak.userprofile.UserProfileProvider','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',NULL),
('fa948e00-32b9-4a71-b6f9-4acb7efb8215','hmac-generated-hs512','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','hmac-generated','org.keycloak.keys.KeyProvider','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',NULL);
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
('01119b71-21f1-4e47-af73-1bc6f9511a40','4cb783c7-ef50-47d4-a532-c860e5839a42','allow-default-scopes','true'),
('05c8550f-1728-440d-8a39-5f9706a6e641','1dc09077-2065-4ca3-a90f-ec4c25a28945','keyUse','SIG'),
('092bd18a-24a4-408b-9bd5-6674e8016404','906825b2-acd2-4669-8269-fe4037a2eb28','allowed-protocol-mapper-types','oidc-usermodel-property-mapper'),
('119a12d8-f9ba-4d4c-ba9f-b763f748d6c7','906825b2-acd2-4669-8269-fe4037a2eb28','allowed-protocol-mapper-types','saml-role-list-mapper'),
('1df624ce-2cc1-4118-9ea3-4f4f1010d372','9832f24d-2c78-492e-a303-4740e8cc68d6','priority','100'),
('2a95abf4-dc9b-4854-9e8f-badc67392abb','906825b2-acd2-4669-8269-fe4037a2eb28','allowed-protocol-mapper-types','oidc-full-name-mapper'),
('3097a0df-7726-489e-bcb4-8c25b3b542dc','497d29b9-ad3e-4843-ab5e-a3ef095fb894','allowed-protocol-mapper-types','oidc-usermodel-property-mapper'),
('30bbf6d5-101f-436f-82a2-f587040dec40','906825b2-acd2-4669-8269-fe4037a2eb28','allowed-protocol-mapper-types','oidc-address-mapper'),
('3dd505f4-d0ce-41fa-8464-4f4796037b04','497d29b9-ad3e-4843-ab5e-a3ef095fb894','allowed-protocol-mapper-types','oidc-full-name-mapper'),
('3e4d7539-a35e-46b1-94b7-085cfbf967d7','9832f24d-2c78-492e-a303-4740e8cc68d6','privateKey','MIIEowIBAAKCAQEAvYj9oYUd8hIiHAjSPfVu06gVCrUwnunyhIKN8HRIkRGuQqpfnGRuMW4ECTJ0RFdMDpLOkEMkqm0oOSmXEHunHrHQ0usmBXzLzYOcqql73v5/RCEHWmGHoam3hgAxZ6qGzSA8OxtLKveBZf6VmZSGF5RUVYUPJR4FXQp1NZFEYl/zNplGSJ2fPYfAUO0g34mg6pB2VsEUqZl7ltn0hZNkbCO3x0sh0SSizwUrejuy+x24XPbGqOWLw97HyD1lqSNh9+mwdS6EyhlBOCQfFCAiZAzmGlOc2TxlezrxiIu+dV6/K2h9oQK4dmtgJpa8cEg0hrJZgdoMLOpf+sslrLxpIwIDAQABAoIBADPFjy5HC8p7LIkG2dLlzyuOfozpuEm4MrACb14OjWHe+AAqxKoV/smOuRiACSU/yT0z2aurQ4EwBuwyUZrFg/1M6fMrGzwlfg/5ktpFKFpdnwrPkNAd0uwUTVaTh+s+t8qhMwKcLniimdxv4ZJNcSFQuYaQrXXgkOt8t052Cz1paZlCijQap0/zdQNO80gx8N1QTQvxBP2D+HIr7nAZdrqHMJpB90akZg+nA0R5U4MTv0l6dB7DPUF8sAUITISUiM9kYN52PWV1G4YxzFi4qm7b7aO/wsS+vN4Sh9o1pOObIgf2PakORjT1G3691x1/jT45LV2YwsVzZB1GhgjcjUUCgYEA/fdaFQMwQgfwHeUVKAff4nvQTk1Ve+EkNGgKZsg4Zavwk+s8F/t4Lec2SppsIYftATUQJ+Ictaf+Ejsdoh16wzn94mMCkhqyqoalmPHMQ1J9laVt1GBdPpGdXQ5vZe0mO/Tn5tvc0x9KI4YTkZBwOPE2mpm8gLqEeTu+R54yjwUCgYEAvw2M+v3eodmi6wVfxKEagmrCJz8ul4nUaZv1/eXbFkLJJnS1TWygg0qCSxkwrP56+tKPL4mCTIrOsMO9fYDnakDGYk/gbd+xglUQzY67cpA4nEoef6Acsxwpe44TAZa6cAUykFSlqOOQLGe/vTwky1gvfoshw+bx0s1Iz4H4gAcCgYBZIunRGi9j3ZlfRLoqNKlVupMgCHCKbDji0+lirb9tn+1uXU/YMwC5S794a76r/iMnG1KyTOA6ud2o1GrQLXya7M25GXsbgJdY1q1kgulob5l4Xnmv4qqXfVA4Cwr6QUP8IzcJhf15dC/3S+WuX32j3rWFiZPpso0wZ9GfHV0taQKBgGEF/qyQNHm5TrVP21y9+/pzQPoxafXnNwoS/A/epS5e6EwxRMl2+uTx980vk7qm2cl7GOApUxSQAXtfTGHqDpu1HYpbyjvCOCFaFdhuPd9mQnmMYoSpySlkieSHODu8Uh4FZbJKan6kYllKruLpIj5qIGSBP7p/FBvbyLgo5wwNAoGBAJb9zATR6V5/Y7+hD8UiQs4iHAST/HdnwLNGh7xHBudx5zUYyWyZL1D2OEGSJ98XKufuY/+0KgRDexit2YfyLbusDbGWfI9+TpCKLgD/Qrm9ML8Cos95Jk4TcWQDqM24Oo+HUL6/g4l5lwu5EltYbKrK7Gk7Se3Y76l5dK8UbPxR'),
('44199a61-324f-4662-a93c-63a9051e526c','1dc09077-2065-4ca3-a90f-ec4c25a28945','priority','100'),
('45997498-e76f-4443-a455-7f42e2ce82af','df0799b2-63e3-4d90-ae77-3c7214ba0ac5','host-sending-registration-request-must-match','true'),
('46499b2f-11b3-4b3c-b98e-d885f17481c7','9832f24d-2c78-492e-a303-4740e8cc68d6','keyUse','ENC'),
('46d3895f-3acf-4025-836c-4d41f91c13bd','497d29b9-ad3e-4843-ab5e-a3ef095fb894','allowed-protocol-mapper-types','saml-role-list-mapper'),
('4e41c745-3f9b-4675-9f7b-64acb90dc2aa','11495879-fd14-479f-931c-1d49775545f1','allow-default-scopes','true'),
('5a5ce500-67cd-42aa-9a53-2ca6a09b278e','328ed1d4-714c-44b5-be08-e95c5769debc','secret','109hMV1TC0ZrktunVIndKw'),
('61b09e52-bab1-4e47-b98d-142e6395ef39','328ed1d4-714c-44b5-be08-e95c5769debc','priority','100'),
('63bf1b1a-2169-44b0-8f4a-289c0f392baf','906825b2-acd2-4669-8269-fe4037a2eb28','allowed-protocol-mapper-types','oidc-usermodel-attribute-mapper'),
('66aa3207-4888-451e-b9f2-47781736a4db','9832f24d-2c78-492e-a303-4740e8cc68d6','algorithm','RSA-OAEP'),
('75fb2c63-d07f-47fd-bf04-96b669787ecb','497d29b9-ad3e-4843-ab5e-a3ef095fb894','allowed-protocol-mapper-types','oidc-address-mapper'),
('7a165bf3-f0bb-4692-91c9-5b6dc7959ac4','906825b2-acd2-4669-8269-fe4037a2eb28','allowed-protocol-mapper-types','oidc-sha256-pairwise-sub-mapper'),
('82bc3f69-30b7-4359-a178-91daa7b8b353','497d29b9-ad3e-4843-ab5e-a3ef095fb894','allowed-protocol-mapper-types','oidc-usermodel-attribute-mapper'),
('86c98686-3316-4892-a827-e2f22c4208fb','497d29b9-ad3e-4843-ab5e-a3ef095fb894','allowed-protocol-mapper-types','saml-user-property-mapper'),
('86e9f288-64a6-4470-987e-f37c8d17ab9c','9832f24d-2c78-492e-a303-4740e8cc68d6','certificate','MIICmzCCAYMCBgGh9KwNhjANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTE5MTYzNjE4WhcNMzYxMTE5MTYzNzU4WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC9iP2hhR3yEiIcCNI99W7TqBUKtTCe6fKEgo3wdEiREa5Cql+cZG4xbgQJMnREV0wOks6QQySqbSg5KZcQe6cesdDS6yYFfMvNg5yqqXve/n9EIQdaYYehqbeGADFnqobNIDw7G0sq94Fl/pWZlIYXlFRVhQ8lHgVdCnU1kURiX/M2mUZInZ89h8BQ7SDfiaDqkHZWwRSpmXuW2fSFk2RsI7fHSyHRJKLPBSt6O7L7Hbhc9sao5YvD3sfIPWWpI2H36bB1LoTKGUE4JB8UICJkDOYaU5zZPGV7OvGIi751Xr8raH2hArh2a2AmlrxwSDSGslmB2gws6l/6yyWsvGkjAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAAX8eHD+SMh+DVSO7jUp7++F92GYWHQsq1stp1xMLIn7gL2CKiiDvwmtaB+NczKIhH5mYDIjWtxCxqQhkDJRunC+OHoM1ev8bXOYMUeuKI6w9+LI0KhdWvPoD5/j9uqtRPeS4HIWqJSl96zsvdFC9ir4E+KzTu5aFy8/BiMT8pIBGeZWQuyMO0VVgMHV+lhI7VXswwxbYGczYVbprR4e7HgHF+UV+FIrsm2th5vL1WmOJ+AypHkigz4eeOytqm63ui+SV31L3VjrIq2F1AsuYRERn1h4FS848Yzq662qEOoKzOUz5WVYHr3BaqR+xKfOcRalbQhxzLW/jDNnWzN+tZo='),
('9409c6b0-379d-459a-aca3-3f08029f7f20','df0799b2-63e3-4d90-ae77-3c7214ba0ac5','client-uris-must-match','true'),
('ab045539-30be-499e-87c9-a39136ccfb2e','fa948e00-32b9-4a71-b6f9-4acb7efb8215','priority','100'),
('b416fda3-f1e6-4c24-8798-7ff74c97a5ad','497d29b9-ad3e-4843-ab5e-a3ef095fb894','allowed-protocol-mapper-types','saml-user-attribute-mapper'),
('b66ef432-bd96-4c16-9c97-aadd7e4c518c','fa948e00-32b9-4a71-b6f9-4acb7efb8215','secret','zhfnwxA3r_jm72NrTEEeTX8_vEeYTkoL7YeYrUo272bqkDGhMOcTJfI4o6E6FxQJwF0WNO9kRackAQyxq6X-ND7ph4x8u_-Vj8BnSOrfvJ3CVEUx_DxXvgfP2r-0OnbiCJ_od2OmNGXrpPT5Nh9LgzwwPHE5RSk0opFtpGpphIA'),
('becd4481-69b7-487e-81d8-f41f16b37625','497d29b9-ad3e-4843-ab5e-a3ef095fb894','allowed-protocol-mapper-types','oidc-sha256-pairwise-sub-mapper'),
('bf3a8ec3-5c3c-4b20-aabf-6d5f6ddcd4cf','1dc09077-2065-4ca3-a90f-ec4c25a28945','certificate','MIICmzCCAYMCBgGh9KwMzDANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTE5MTYzNjE4WhcNMzYxMTE5MTYzNzU4WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCctBO4k35DDVnGbStqiOfy5vSi4ieypXMscrVjzSHS3MBHhcCR9W0vj1v7wQbOIXFh+QbN2uAybjIEXlHRqKLpaljJXDyCLJCHUAfhgb4MdJlshYhR9h5vCMDcsDNgXmUe4gENlv6v7bAShhiNCxvvpM6FbBu4WyLzI6JW077+3zhO+DE9OGkDs2IETHxH1KnHYcX0IQzKTrO+WOBLc2KUf1S38rj2w2XYfvq3hDZ7VORsiwipYB0rUKGXpTB+ecUlbUpao57zXUcQSMedbS8V+QVXVqZEFpHq47SwFN8NuuU7z1RUNm3+gvRBsG/N4vfkPWTQojP2xrPkP9meqfHrAgMBAAEwDQYJKoZIhvcNAQELBQADggEBADhPpNniafNbxeLVveRdBiSdxm45jjv1hW+vzbZj3vS6j2SnVsf8pi97geI7Ohj7IAtWoWkOMWtZ5taK+SX9WiNSPl1J/6F7x/Z289afZOfVBffMa50uB6LG7XJsINL+CP4tG8CCzc8KDuke5+zj6l5OERzeh2kJEqOJ/tJZhT4cVBNMJaiwDYZqB0fzK2fojyfUoiV5Nx54h0qn1OnkBNQtbXp6rSPh1WyCYRRG7bbCySTL6cJ2OMrDHzXTHiHiA7069+U80nvm2TdAfviDbnfJN1/yHwjZ0+Kr74y4rhv6JlsI3gsQkgyIFag1fUL9VSV8EeCVtzAZdsxcBAFu6to='),
('c6c89d0b-1fbd-4117-82db-04c4e1644fc2','906825b2-acd2-4669-8269-fe4037a2eb28','allowed-protocol-mapper-types','saml-user-attribute-mapper'),
('d572bb97-7df2-41ad-8afd-0f44c6d1e572','fa948e00-32b9-4a71-b6f9-4acb7efb8215','kid','3ab32262-78d4-428b-b0b4-0e32403d8d60'),
('da8a7070-6d35-4ecc-a9c8-534ae00ccfb9','4902ad0f-bdbe-49d7-b3f3-b91dffadfd6d','max-clients','200'),
('e23f4198-dda7-4885-b601-4b5aef32919a','328ed1d4-714c-44b5-be08-e95c5769debc','kid','f8ceba28-9fb9-4e8e-9e52-bf7b73cf31c4'),
('ede0ea64-8b16-4407-8a32-59e705b3ab56','906825b2-acd2-4669-8269-fe4037a2eb28','allowed-protocol-mapper-types','saml-user-property-mapper'),
('f1e8c861-ddb4-4541-a096-1dffc508a7c4','e6c82955-1a1a-4254-8fd7-b0e586587184','kc.user.profile.config','{\"attributes\":[{\"name\":\"username\",\"displayName\":\"${username}\",\"validations\":{\"length\":{\"min\":3,\"max\":255},\"username-prohibited-characters\":{},\"up-username-not-idn-homograph\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"email\",\"displayName\":\"${email}\",\"validations\":{\"email\":{},\"length\":{\"max\":255}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"firstName\",\"displayName\":\"${firstName}\",\"validations\":{\"length\":{\"max\":255},\"person-name-prohibited-characters\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"lastName\",\"displayName\":\"${lastName}\",\"validations\":{\"length\":{\"max\":255},\"person-name-prohibited-characters\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false}],\"groups\":[{\"name\":\"user-metadata\",\"displayHeader\":\"User metadata\",\"displayDescription\":\"Attributes, which refer to user metadata\"}]}'),
('f25346da-2c93-4b28-a33f-6827a7af417e','1dc09077-2065-4ca3-a90f-ec4c25a28945','privateKey','MIIEowIBAAKCAQEAnLQTuJN+Qw1Zxm0raojn8ub0ouInsqVzLHK1Y80h0tzAR4XAkfVtL49b+8EGziFxYfkGzdrgMm4yBF5R0aii6WpYyVw8giyQh1AH4YG+DHSZbIWIUfYebwjA3LAzYF5lHuIBDZb+r+2wEoYYjQsb76TOhWwbuFsi8yOiVtO+/t84TvgxPThpA7NiBEx8R9Spx2HF9CEMyk6zvljgS3NilH9Ut/K49sNl2H76t4Q2e1TkbIsIqWAdK1Chl6UwfnnFJW1KWqOe811HEEjHnW0vFfkFV1amRBaR6uO0sBTfDbrlO89UVDZt/oL0QbBvzeL35D1k0KIz9saz5D/Znqnx6wIDAQABAoIBADerOX5O14IWkhgN3GiiblQ6fBoJYbTzVfEqZwona6avSZefCoRPvhQxR6ouLq637sGxaBtlcFQ6FYa7wzFKSWXGo/gUzmIoVsfbRJF2N//QxFhrL7x+RN2JLIq6BeZsYlwQSfN7+sqhE/XgsYQZuDjwQXXgrBBYQBhERn22B5ofQGDEz55ak8EiynggxklsKfyMRcQQJ3856vaEDEqIUcf8a1AtsJN8gcvi9ozxBFJTdeyBcNngxPGLctUW+YuF6YsyBi5TLEXSou6ILOXeAnbu9anAJzW7SbAEbs+u0q3h2GmB6AC5wa7hXNui+i7PQwa+lH2+tipF63bgHucQVrECgYEAyMNmeB20QVUzFQbrHGxLjsRefpPF7x4j9m9OmllPYOLrofZ4/Xu8FqQBJCzTOK5nfy4LSN/YAhx6XZXKVRcvBsWmKlWnLLVJdkHd1L7B9GQjjLEbmF+0wVeJFg38d4kzvjHPkaUUfrid6i1ton3W/8kibH5QalTwDRoEQX+WMjUCgYEAx9FbOX7CFMW3yfpU94HIzHOEYsu30FYOQj2zLdZLA//XcGEv1V+SUurQA7Z7DhTMDdRPcQWo7fjzjcgsjCngXDyvP9vkP9PfKQtX43m4FysfM4uJC++oep6XFiHeUk91EozjLWDvMkX4nUyrl5zHwQ/OYgelYJdZBLpQ0XYmF58CgYEAlJtG+zyJlB673CGt4PEskLY8eBdsWU6HMkA7/7aCMmZmIxIthvyTQnMNwThI9VjrlVGA2uWOoClyTlm1Vnz9u1aMZCPYxhg/E4E38eVt7jg9tEPY+FZHlyHzgFbD/buaiHuYeOeoHxELGy+bSr85aUb56zMo1TygICKU6eLGS80CgYBTZoSm+MtVFDlj6kJwlBEVlNmayuDL6j9FUq9o4FqrLqvjUg0/CAbw6OUtx4qRFAkfdJA74lriCNjPQs+lKQ1mMkYLZ2JbablpTjy+y10U/oClaQYonz05ANya9kPvIw8AUSG5HQ55c08TiJ7ORzfw0wIXVI2oRUN4f7Of2aqIjQKBgB8bT05wpFSC25MthHiLga9dM6YMrx+4EnSZLXsIO0UIBf2ZRAFrXCxSl6dhXegdweaNxIVKfUpVQtUN+ycnYARU2vd8wA/RoEPg5mLzpzgaUifFm2ZPI/PrGBEn6wb7UE0jhBIhGVGcoRG7GmcJS6Uwyfh4tx3dxQz8vH6uqezc'),
('f99a1b4f-8b92-4d70-8835-3b619c3400fa','fa948e00-32b9-4a71-b6f9-4acb7efb8215','algorithm','HS512');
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
('0999f4c0-eedc-49f0-92d1-30a262e79d5d','0fd3c1e8-efb5-4661-826a-9b13630567ee'),
('0999f4c0-eedc-49f0-92d1-30a262e79d5d','3495f158-fc86-4e15-9f30-affaefb5cf1e'),
('1e64734f-6063-4932-b9f8-d2e22609b696','5ac5dd38-8b73-4c48-a418-013f6d261547'),
('2589db6a-0b28-47b5-8420-2cce5a1e14e7','ba3f37f3-e6a7-4437-82b2-9f493bdf2a41'),
('b0ef77f9-a067-404b-9e07-a490a1ad1595','0999f4c0-eedc-49f0-92d1-30a262e79d5d'),
('b0ef77f9-a067-404b-9e07-a490a1ad1595','0fd3c1e8-efb5-4661-826a-9b13630567ee'),
('b0ef77f9-a067-404b-9e07-a490a1ad1595','2589db6a-0b28-47b5-8420-2cce5a1e14e7'),
('b0ef77f9-a067-404b-9e07-a490a1ad1595','3495f158-fc86-4e15-9f30-affaefb5cf1e'),
('b0ef77f9-a067-404b-9e07-a490a1ad1595','37e8f6c7-973d-49bb-9ae4-1e6336eb92ec'),
('b0ef77f9-a067-404b-9e07-a490a1ad1595','481ea28a-cf55-4bed-a8f9-3af7f549e64c'),
('b0ef77f9-a067-404b-9e07-a490a1ad1595','4ab88188-801b-448a-aae3-f0bcfac45c40'),
('b0ef77f9-a067-404b-9e07-a490a1ad1595','587cf56d-4820-4377-9b9f-5eb01a58c142'),
('b0ef77f9-a067-404b-9e07-a490a1ad1595','62b40a15-eaff-4f8c-b96f-a6e374bcc584'),
('b0ef77f9-a067-404b-9e07-a490a1ad1595','6e5c54b3-3418-406b-9a96-c01f32f41dc1'),
('b0ef77f9-a067-404b-9e07-a490a1ad1595','6e603cb4-14ba-40db-b972-77b834bfb3a8'),
('b0ef77f9-a067-404b-9e07-a490a1ad1595','7b7a8650-a87d-46bf-9c14-057a2732115b'),
('b0ef77f9-a067-404b-9e07-a490a1ad1595','7fd54bac-8acd-494c-bfc8-5d88e8e45de3'),
('b0ef77f9-a067-404b-9e07-a490a1ad1595','85ab82e7-0b34-41f1-bcfb-33e3fc5f0a13'),
('b0ef77f9-a067-404b-9e07-a490a1ad1595','924a9e08-4703-4d4a-8f0b-9e3764e75b7a'),
('b0ef77f9-a067-404b-9e07-a490a1ad1595','b976fc44-d118-4c97-b676-2ddee4818445'),
('b0ef77f9-a067-404b-9e07-a490a1ad1595','ba3f37f3-e6a7-4437-82b2-9f493bdf2a41'),
('b0ef77f9-a067-404b-9e07-a490a1ad1595','c85e719a-2aea-4c36-b776-dccb3de23ad5'),
('b0ef77f9-a067-404b-9e07-a490a1ad1595','cf62443a-db8b-42eb-805d-17b7a92d59bb'),
('d3da92d3-1ebe-4016-ade4-d434cf509d32','0f529a83-e280-4215-a0dc-567145fa085c'),
('d3da92d3-1ebe-4016-ade4-d434cf509d32','1e64734f-6063-4932-b9f8-d2e22609b696'),
('d3da92d3-1ebe-4016-ade4-d434cf509d32','72ff22e3-e67e-4773-a7ad-34ca01572319'),
('d3da92d3-1ebe-4016-ade4-d434cf509d32','e1454f0e-957f-4d7c-9bdd-6540d9c98a07'),
('e6f04e0d-857d-4660-9551-a5f4f926f5d5','94e94488-8a5f-482e-bad8-c39004c3fb9a');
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
('1.0.0.Final-KEYCLOAK-5461','sthorger@redhat.com','META-INF/jpa-changelog-1.0.0.Final.xml','2026-11-19 16:37:50',1,'EXECUTED','9:6f1016664e21e16d26517a4418f5e3df','createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.0.0.Final-KEYCLOAK-5461','sthorger@redhat.com','META-INF/db2-jpa-changelog-1.0.0.Final.xml','2026-11-19 16:37:50',2,'MARK_RAN','9:828775b1596a07d1200ba1d49e5e3941','createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.1.0.Beta1','sthorger@redhat.com','META-INF/jpa-changelog-1.1.0.Beta1.xml','2026-11-19 16:37:50',3,'EXECUTED','9:5f090e44a7d595883c1fb61f4b41fd38','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=CLIENT_ATTRIBUTES; createTable tableName=CLIENT_SESSION_NOTE; createTable tableName=APP_NODE_REGISTRATIONS; addColumn table...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.1.0.Final','sthorger@redhat.com','META-INF/jpa-changelog-1.1.0.Final.xml','2026-11-19 16:37:50',4,'EXECUTED','9:c07e577387a3d2c04d1adc9aaad8730e','renameColumn newColumnName=EVENT_TIME, oldColumnName=TIME, tableName=EVENT_ENTITY','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.2.0.Beta1','psilva@redhat.com','META-INF/jpa-changelog-1.2.0.Beta1.xml','2026-11-19 16:37:50',5,'EXECUTED','9:b68ce996c655922dbcd2fe6b6ae72686','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.2.0.Beta1','psilva@redhat.com','META-INF/db2-jpa-changelog-1.2.0.Beta1.xml','2026-11-19 16:37:50',6,'MARK_RAN','9:543b5c9989f024fe35c6f6c5a97de88e','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.2.0.RC1','bburke@redhat.com','META-INF/jpa-changelog-1.2.0.CR1.xml','2026-11-19 16:37:51',7,'EXECUTED','9:765afebbe21cf5bbca048e632df38336','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.2.0.RC1','bburke@redhat.com','META-INF/db2-jpa-changelog-1.2.0.CR1.xml','2026-11-19 16:37:51',8,'MARK_RAN','9:db4a145ba11a6fdaefb397f6dbf829a1','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.2.0.Final','keycloak','META-INF/jpa-changelog-1.2.0.Final.xml','2026-11-19 16:37:51',9,'EXECUTED','9:9d05c7be10cdb873f8bcb41bc3a8ab23','update tableName=CLIENT; update tableName=CLIENT; update tableName=CLIENT','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.3.0','bburke@redhat.com','META-INF/jpa-changelog-1.3.0.xml','2026-11-19 16:37:51',10,'EXECUTED','9:18593702353128d53111f9b1ff0b82b8','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=ADMI...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.4.0','bburke@redhat.com','META-INF/jpa-changelog-1.4.0.xml','2026-11-19 16:37:51',11,'EXECUTED','9:6122efe5f090e41a85c0f1c9e52cbb62','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.4.0','bburke@redhat.com','META-INF/db2-jpa-changelog-1.4.0.xml','2026-11-19 16:37:51',12,'MARK_RAN','9:e1ff28bf7568451453f844c5d54bb0b5','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.5.0','bburke@redhat.com','META-INF/jpa-changelog-1.5.0.xml','2026-11-19 16:37:52',13,'EXECUTED','9:7af32cd8957fbc069f796b61217483fd','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.6.1_from15','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 16:37:52',14,'EXECUTED','9:6005e15e84714cd83226bf7879f54190','addColumn tableName=REALM; addColumn tableName=KEYCLOAK_ROLE; addColumn tableName=CLIENT; createTable tableName=OFFLINE_USER_SESSION; createTable tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_US_SES_PK2, tableName=...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.6.1_from16-pre','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 16:37:52',15,'MARK_RAN','9:bf656f5a2b055d07f314431cae76f06c','delete tableName=OFFLINE_CLIENT_SESSION; delete tableName=OFFLINE_USER_SESSION','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.6.1_from16','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 16:37:52',16,'MARK_RAN','9:f8dadc9284440469dcf71e25ca6ab99b','dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_US_SES_PK, tableName=OFFLINE_USER_SESSION; dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_CL_SES_PK, tableName=OFFLINE_CLIENT_SESSION; addColumn tableName=OFFLINE_USER_SESSION; update tableName=OF...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.6.1','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 16:37:52',17,'EXECUTED','9:d41d8cd98f00b204e9800998ecf8427e','empty','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.7.0','bburke@redhat.com','META-INF/jpa-changelog-1.7.0.xml','2026-11-19 16:37:52',18,'EXECUTED','9:3368ff0be4c2855ee2dd9ca813b38d8e','createTable tableName=KEYCLOAK_GROUP; createTable tableName=GROUP_ROLE_MAPPING; createTable tableName=GROUP_ATTRIBUTE; createTable tableName=USER_GROUP_MEMBERSHIP; createTable tableName=REALM_DEFAULT_GROUPS; addColumn tableName=IDENTITY_PROVIDER; ...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.8.0','mposolda@redhat.com','META-INF/jpa-changelog-1.8.0.xml','2026-11-19 16:37:52',19,'EXECUTED','9:8ac2fb5dd030b24c0570a763ed75ed20','addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.8.0-2','keycloak','META-INF/jpa-changelog-1.8.0.xml','2026-11-19 16:37:52',20,'EXECUTED','9:f91ddca9b19743db60e3057679810e6c','dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.8.0','mposolda@redhat.com','META-INF/db2-jpa-changelog-1.8.0.xml','2026-11-19 16:37:52',21,'MARK_RAN','9:831e82914316dc8a57dc09d755f23c51','addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.8.0-2','keycloak','META-INF/db2-jpa-changelog-1.8.0.xml','2026-11-19 16:37:52',22,'MARK_RAN','9:f91ddca9b19743db60e3057679810e6c','dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.9.0','mposolda@redhat.com','META-INF/jpa-changelog-1.9.0.xml','2026-11-19 16:37:52',23,'EXECUTED','9:bc3d0f9e823a69dc21e23e94c7a94bb1','update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=REALM; update tableName=REALM; customChange; dr...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.9.1','keycloak','META-INF/jpa-changelog-1.9.1.xml','2026-11-19 16:37:52',24,'EXECUTED','9:c9999da42f543575ab790e76439a2679','modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=PUBLIC_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.9.1','keycloak','META-INF/db2-jpa-changelog-1.9.1.xml','2026-11-19 16:37:52',25,'MARK_RAN','9:0d6c65c6f58732d81569e77b10ba301d','modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('1.9.2','keycloak','META-INF/jpa-changelog-1.9.2.xml','2026-11-19 16:37:52',26,'EXECUTED','9:fc576660fc016ae53d2d4778d84d86d0','createIndex indexName=IDX_USER_EMAIL, tableName=USER_ENTITY; createIndex indexName=IDX_USER_ROLE_MAPPING, tableName=USER_ROLE_MAPPING; createIndex indexName=IDX_USER_GROUP_MAPPING, tableName=USER_GROUP_MEMBERSHIP; createIndex indexName=IDX_USER_CO...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('authz-2.0.0','psilva@redhat.com','META-INF/jpa-changelog-authz-2.0.0.xml','2026-11-19 16:37:53',27,'EXECUTED','9:43ed6b0da89ff77206289e87eaa9c024','createTable tableName=RESOURCE_SERVER; addPrimaryKey constraintName=CONSTRAINT_FARS, tableName=RESOURCE_SERVER; addUniqueConstraint constraintName=UK_AU8TT6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER; createTable tableName=RESOURCE_SERVER_RESOU...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('authz-2.5.1','psilva@redhat.com','META-INF/jpa-changelog-authz-2.5.1.xml','2026-11-19 16:37:53',28,'EXECUTED','9:44bae577f551b3738740281eceb4ea70','update tableName=RESOURCE_SERVER_POLICY','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('2.1.0-KEYCLOAK-5461','bburke@redhat.com','META-INF/jpa-changelog-2.1.0.xml','2026-11-19 16:37:53',29,'EXECUTED','9:bd88e1f833df0420b01e114533aee5e8','createTable tableName=BROKER_LINK; createTable tableName=FED_USER_ATTRIBUTE; createTable tableName=FED_USER_CONSENT; createTable tableName=FED_USER_CONSENT_ROLE; createTable tableName=FED_USER_CONSENT_PROT_MAPPER; createTable tableName=FED_USER_CR...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('2.2.0','bburke@redhat.com','META-INF/jpa-changelog-2.2.0.xml','2026-11-19 16:37:53',30,'EXECUTED','9:a7022af5267f019d020edfe316ef4371','addColumn tableName=ADMIN_EVENT_ENTITY; createTable tableName=CREDENTIAL_ATTRIBUTE; createTable tableName=FED_CREDENTIAL_ATTRIBUTE; modifyDataType columnName=VALUE, tableName=CREDENTIAL; addForeignKeyConstraint baseTableName=FED_CREDENTIAL_ATTRIBU...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('2.3.0','bburke@redhat.com','META-INF/jpa-changelog-2.3.0.xml','2026-11-19 16:37:53',31,'EXECUTED','9:fc155c394040654d6a79227e56f5e25a','createTable tableName=FEDERATED_USER; addPrimaryKey constraintName=CONSTR_FEDERATED_USER, tableName=FEDERATED_USER; dropDefaultValue columnName=TOTP, tableName=USER_ENTITY; dropColumn columnName=TOTP, tableName=USER_ENTITY; addColumn tableName=IDE...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('2.4.0','bburke@redhat.com','META-INF/jpa-changelog-2.4.0.xml','2026-11-19 16:37:53',32,'EXECUTED','9:eac4ffb2a14795e5dc7b426063e54d88','customChange','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('2.5.0','bburke@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 16:37:53',33,'EXECUTED','9:54937c05672568c4c64fc9524c1e9462','customChange; modifyDataType columnName=USER_ID, tableName=OFFLINE_USER_SESSION','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('2.5.0-unicode-oracle','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 16:37:53',34,'MARK_RAN','9:3a32bace77c84d7678d035a7f5a8084e','modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('2.5.0-unicode-other-dbs','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 16:37:54',35,'EXECUTED','9:33d72168746f81f98ae3a1e8e0ca3554','modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('2.5.0-duplicate-email-support','slawomir@dabek.name','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 16:37:54',36,'EXECUTED','9:61b6d3d7a4c0e0024b0c839da283da0c','addColumn tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('2.5.0-unique-group-names','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 16:37:54',37,'EXECUTED','9:8dcac7bdf7378e7d823cdfddebf72fda','addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('2.5.1','bburke@redhat.com','META-INF/jpa-changelog-2.5.1.xml','2026-11-19 16:37:54',38,'EXECUTED','9:a2b870802540cb3faa72098db5388af3','addColumn tableName=FED_USER_CONSENT','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('3.0.0','bburke@redhat.com','META-INF/jpa-changelog-3.0.0.xml','2026-11-19 16:37:54',39,'EXECUTED','9:132a67499ba24bcc54fb5cbdcfe7e4c0','addColumn tableName=IDENTITY_PROVIDER','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('3.2.0-fix','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 16:37:54',40,'MARK_RAN','9:938f894c032f5430f2b0fafb1a243462','addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('3.2.0-fix-with-keycloak-5416','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 16:37:54',41,'MARK_RAN','9:845c332ff1874dc5d35974b0babf3006','dropIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS; addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS; createIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('3.2.0-fix-offline-sessions','hmlnarik','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 16:37:54',42,'EXECUTED','9:fc86359c079781adc577c5a217e4d04c','customChange','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('3.2.0-fixed','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 16:37:54',43,'EXECUTED','9:59a64800e3c0d09b825f8a3b444fa8f4','addColumn tableName=REALM; dropPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_PK2, tableName=OFFLINE_CLIENT_SESSION; dropColumn columnName=CLIENT_SESSION_ID, tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_P...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('3.3.0','keycloak','META-INF/jpa-changelog-3.3.0.xml','2026-11-19 16:37:54',44,'EXECUTED','9:d48d6da5c6ccf667807f633fe489ce88','addColumn tableName=USER_ENTITY','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('authz-3.4.0.CR1-resource-server-pk-change-part1','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 16:37:54',45,'EXECUTED','9:dde36f7973e80d71fceee683bc5d2951','addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_RESOURCE; addColumn tableName=RESOURCE_SERVER_SCOPE','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('authz-3.4.0.CR1-resource-server-pk-change-part2-KEYCLOAK-6095','hmlnarik@redhat.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 16:37:54',46,'EXECUTED','9:b855e9b0a406b34fa323235a0cf4f640','customChange','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('authz-3.4.0.CR1-resource-server-pk-change-part3-fixed','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 16:37:54',47,'MARK_RAN','9:51abbacd7b416c50c4421a8cabf7927e','dropIndex indexName=IDX_RES_SERV_POL_RES_SERV, tableName=RESOURCE_SERVER_POLICY; dropIndex indexName=IDX_RES_SRV_RES_RES_SRV, tableName=RESOURCE_SERVER_RESOURCE; dropIndex indexName=IDX_RES_SRV_SCOPE_RES_SRV, tableName=RESOURCE_SERVER_SCOPE','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('authz-3.4.0.CR1-resource-server-pk-change-part3-fixed-nodropindex','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 16:37:54',48,'EXECUTED','9:bdc99e567b3398bac83263d375aad143','addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_POLICY; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_RESOURCE; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, ...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('authn-3.4.0.CR1-refresh-token-max-reuse','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 16:37:54',49,'EXECUTED','9:d198654156881c46bfba39abd7769e69','addColumn tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('3.4.0','keycloak','META-INF/jpa-changelog-3.4.0.xml','2026-11-19 16:37:54',50,'EXECUTED','9:cfdd8736332ccdd72c5256ccb42335db','addPrimaryKey constraintName=CONSTRAINT_REALM_DEFAULT_ROLES, tableName=REALM_DEFAULT_ROLES; addPrimaryKey constraintName=CONSTRAINT_COMPOSITE_ROLE, tableName=COMPOSITE_ROLE; addPrimaryKey constraintName=CONSTR_REALM_DEFAULT_GROUPS, tableName=REALM...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('3.4.0-KEYCLOAK-5230','hmlnarik@redhat.com','META-INF/jpa-changelog-3.4.0.xml','2026-11-19 16:37:54',51,'EXECUTED','9:7c84de3d9bd84d7f077607c1a4dcb714','createIndex indexName=IDX_FU_ATTRIBUTE, tableName=FED_USER_ATTRIBUTE; createIndex indexName=IDX_FU_CONSENT, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CONSENT_RU, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CREDENTIAL, t...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('3.4.1','psilva@redhat.com','META-INF/jpa-changelog-3.4.1.xml','2026-11-19 16:37:54',52,'EXECUTED','9:5a6bb36cbefb6a9d6928452c0852af2d','modifyDataType columnName=VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('3.4.2','keycloak','META-INF/jpa-changelog-3.4.2.xml','2026-11-19 16:37:54',53,'EXECUTED','9:8f23e334dbc59f82e0a328373ca6ced0','update tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('3.4.2-KEYCLOAK-5172','mkanis@redhat.com','META-INF/jpa-changelog-3.4.2.xml','2026-11-19 16:37:54',54,'EXECUTED','9:9156214268f09d970cdf0e1564d866af','update tableName=CLIENT','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('4.0.0-KEYCLOAK-6335','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 16:37:54',55,'EXECUTED','9:db806613b1ed154826c02610b7dbdf74','createTable tableName=CLIENT_AUTH_FLOW_BINDINGS; addPrimaryKey constraintName=C_CLI_FLOW_BIND, tableName=CLIENT_AUTH_FLOW_BINDINGS','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('4.0.0-CLEANUP-UNUSED-TABLE','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 16:37:54',56,'EXECUTED','9:229a041fb72d5beac76bb94a5fa709de','dropTable tableName=CLIENT_IDENTITY_PROV_MAPPING','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('4.0.0-KEYCLOAK-6228','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 16:37:54',57,'EXECUTED','9:079899dade9c1e683f26b2aa9ca6ff04','dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; dropNotNullConstraint columnName=CLIENT_ID, tableName=USER_CONSENT; addColumn tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHO...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('4.0.0-KEYCLOAK-5579-fixed','mposolda@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 16:37:55',58,'EXECUTED','9:139b79bcbbfe903bb1c2d2a4dbf001d9','dropForeignKeyConstraint baseTableName=CLIENT_TEMPLATE_ATTRIBUTES, constraintName=FK_CL_TEMPL_ATTR_TEMPL; renameTable newTableName=CLIENT_SCOPE_ATTRIBUTES, oldTableName=CLIENT_TEMPLATE_ATTRIBUTES; renameColumn newColumnName=SCOPE_ID, oldColumnName...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('authz-4.0.0.CR1','psilva@redhat.com','META-INF/jpa-changelog-authz-4.0.0.CR1.xml','2026-11-19 16:37:55',59,'EXECUTED','9:b55738ad889860c625ba2bf483495a04','createTable tableName=RESOURCE_SERVER_PERM_TICKET; addPrimaryKey constraintName=CONSTRAINT_FAPMT, tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRHO213XCX4WNKOG82SSPMT...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('authz-4.0.0.Beta3','psilva@redhat.com','META-INF/jpa-changelog-authz-4.0.0.Beta3.xml','2026-11-19 16:37:55',60,'EXECUTED','9:e0057eac39aa8fc8e09ac6cfa4ae15fe','addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRPO2128CX4WNKOG82SSRFY, referencedTableName=RESOURCE_SERVER_POLICY','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('authz-4.2.0.Final','mhajas@redhat.com','META-INF/jpa-changelog-authz-4.2.0.Final.xml','2026-11-19 16:37:55',61,'EXECUTED','9:42a33806f3a0443fe0e7feeec821326c','createTable tableName=RESOURCE_URIS; addForeignKeyConstraint baseTableName=RESOURCE_URIS, constraintName=FK_RESOURCE_SERVER_URIS, referencedTableName=RESOURCE_SERVER_RESOURCE; customChange; dropColumn columnName=URI, tableName=RESOURCE_SERVER_RESO...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('authz-4.2.0.Final-KEYCLOAK-9944','hmlnarik@redhat.com','META-INF/jpa-changelog-authz-4.2.0.Final.xml','2026-11-19 16:37:55',62,'EXECUTED','9:9968206fca46eecc1f51db9c024bfe56','addPrimaryKey constraintName=CONSTRAINT_RESOUR_URIS_PK, tableName=RESOURCE_URIS','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('4.2.0-KEYCLOAK-6313','wadahiro@gmail.com','META-INF/jpa-changelog-4.2.0.xml','2026-11-19 16:37:55',63,'EXECUTED','9:92143a6daea0a3f3b8f598c97ce55c3d','addColumn tableName=REQUIRED_ACTION_PROVIDER','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('4.3.0-KEYCLOAK-7984','wadahiro@gmail.com','META-INF/jpa-changelog-4.3.0.xml','2026-11-19 16:37:55',64,'EXECUTED','9:82bab26a27195d889fb0429003b18f40','update tableName=REQUIRED_ACTION_PROVIDER','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('4.6.0-KEYCLOAK-7950','psilva@redhat.com','META-INF/jpa-changelog-4.6.0.xml','2026-11-19 16:37:55',65,'EXECUTED','9:e590c88ddc0b38b0ae4249bbfcb5abc3','update tableName=RESOURCE_SERVER_RESOURCE','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('4.6.0-KEYCLOAK-8377','keycloak','META-INF/jpa-changelog-4.6.0.xml','2026-11-19 16:37:55',66,'EXECUTED','9:5c1f475536118dbdc38d5d7977950cc0','createTable tableName=ROLE_ATTRIBUTE; addPrimaryKey constraintName=CONSTRAINT_ROLE_ATTRIBUTE_PK, tableName=ROLE_ATTRIBUTE; addForeignKeyConstraint baseTableName=ROLE_ATTRIBUTE, constraintName=FK_ROLE_ATTRIBUTE_ID, referencedTableName=KEYCLOAK_ROLE...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('4.6.0-KEYCLOAK-8555','gideonray@gmail.com','META-INF/jpa-changelog-4.6.0.xml','2026-11-19 16:37:55',67,'EXECUTED','9:e7c9f5f9c4d67ccbbcc215440c718a17','createIndex indexName=IDX_COMPONENT_PROVIDER_TYPE, tableName=COMPONENT','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('4.7.0-KEYCLOAK-1267','sguilhen@redhat.com','META-INF/jpa-changelog-4.7.0.xml','2026-11-19 16:37:55',68,'EXECUTED','9:88e0bfdda924690d6f4e430c53447dd5','addColumn tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('4.7.0-KEYCLOAK-7275','keycloak','META-INF/jpa-changelog-4.7.0.xml','2026-11-19 16:37:55',69,'EXECUTED','9:f53177f137e1c46b6a88c59ec1cb5218','renameColumn newColumnName=CREATED_ON, oldColumnName=LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION; addNotNullConstraint columnName=CREATED_ON, tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_USER_SESSION; customChange; createIn...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('4.8.0-KEYCLOAK-8835','sguilhen@redhat.com','META-INF/jpa-changelog-4.8.0.xml','2026-11-19 16:37:55',70,'EXECUTED','9:a74d33da4dc42a37ec27121580d1459f','addNotNullConstraint columnName=SSO_MAX_LIFESPAN_REMEMBER_ME, tableName=REALM; addNotNullConstraint columnName=SSO_IDLE_TIMEOUT_REMEMBER_ME, tableName=REALM','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('authz-7.0.0-KEYCLOAK-10443','psilva@redhat.com','META-INF/jpa-changelog-authz-7.0.0.xml','2026-11-19 16:37:55',71,'EXECUTED','9:fd4ade7b90c3b67fae0bfcfcb42dfb5f','addColumn tableName=RESOURCE_SERVER','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('8.0.0-adding-credential-columns','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 16:37:55',72,'EXECUTED','9:aa072ad090bbba210d8f18781b8cebf4','addColumn tableName=CREDENTIAL; addColumn tableName=FED_USER_CREDENTIAL','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('8.0.0-updating-credential-data-not-oracle-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 16:37:55',73,'EXECUTED','9:1ae6be29bab7c2aa376f6983b932be37','update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('8.0.0-updating-credential-data-oracle-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 16:37:55',74,'MARK_RAN','9:14706f286953fc9a25286dbd8fb30d97','update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('8.0.0-credential-cleanup-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 16:37:55',75,'EXECUTED','9:2b9cc12779be32c5b40e2e67711a218b','dropDefaultValue columnName=COUNTER, tableName=CREDENTIAL; dropDefaultValue columnName=DIGITS, tableName=CREDENTIAL; dropDefaultValue columnName=PERIOD, tableName=CREDENTIAL; dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; dropColumn ...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('8.0.0-resource-tag-support','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 16:37:55',76,'EXECUTED','9:91fa186ce7a5af127a2d7a91ee083cc5','addColumn tableName=MIGRATION_MODEL; createIndex indexName=IDX_UPDATE_TIME, tableName=MIGRATION_MODEL','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('9.0.0-always-display-client','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 16:37:55',77,'EXECUTED','9:6335e5c94e83a2639ccd68dd24e2e5ad','addColumn tableName=CLIENT','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('9.0.0-drop-constraints-for-column-increase','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 16:37:55',78,'MARK_RAN','9:6bdb5658951e028bfe16fa0a8228b530','dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5PMT, tableName=RESOURCE_SERVER_PERM_TICKET; dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER_RESOURCE; dropPrimaryKey constraintName=CONSTRAINT_O...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('9.0.0-increase-column-size-federated-fk','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 16:37:55',79,'EXECUTED','9:d5bc15a64117ccad481ce8792d4c608f','modifyDataType columnName=CLIENT_ID, tableName=FED_USER_CONSENT; modifyDataType columnName=CLIENT_REALM_CONSTRAINT, tableName=KEYCLOAK_ROLE; modifyDataType columnName=OWNER, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=CLIENT_ID, ta...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('9.0.0-recreate-constraints-after-column-increase','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 16:37:55',80,'MARK_RAN','9:077cba51999515f4d3e7ad5619ab592c','addNotNullConstraint columnName=CLIENT_ID, tableName=OFFLINE_CLIENT_SESSION; addNotNullConstraint columnName=OWNER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNullConstraint columnName=REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNull...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('9.0.1-add-index-to-client.client_id','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 16:37:55',81,'EXECUTED','9:be969f08a163bf47c6b9e9ead8ac2afb','createIndex indexName=IDX_CLIENT_ID, tableName=CLIENT','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('9.0.1-KEYCLOAK-12579-drop-constraints','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 16:37:55',82,'MARK_RAN','9:6d3bb4408ba5a72f39bd8a0b301ec6e3','dropUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('9.0.1-KEYCLOAK-12579-add-not-null-constraint','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 16:37:55',83,'EXECUTED','9:966bda61e46bebf3cc39518fbed52fa7','addNotNullConstraint columnName=PARENT_GROUP, tableName=KEYCLOAK_GROUP','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('9.0.1-KEYCLOAK-12579-recreate-constraints','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 16:37:55',84,'MARK_RAN','9:8dcac7bdf7378e7d823cdfddebf72fda','addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('9.0.1-add-index-to-events','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 16:37:55',85,'EXECUTED','9:7d93d602352a30c0c317e6a609b56599','createIndex indexName=IDX_EVENT_TIME, tableName=EVENT_ENTITY','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('map-remove-ri','keycloak','META-INF/jpa-changelog-11.0.0.xml','2026-11-19 16:37:55',86,'EXECUTED','9:71c5969e6cdd8d7b6f47cebc86d37627','dropForeignKeyConstraint baseTableName=REALM, constraintName=FK_TRAF444KK6QRKMS7N56AIWQ5Y; dropForeignKeyConstraint baseTableName=KEYCLOAK_ROLE, constraintName=FK_KJHO5LE2C0RAL09FL8CM9WFW9','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('map-remove-ri','keycloak','META-INF/jpa-changelog-12.0.0.xml','2026-11-19 16:37:55',87,'EXECUTED','9:a9ba7d47f065f041b7da856a81762021','dropForeignKeyConstraint baseTableName=REALM_DEFAULT_GROUPS, constraintName=FK_DEF_GROUPS_GROUP; dropForeignKeyConstraint baseTableName=REALM_DEFAULT_ROLES, constraintName=FK_H4WPD7W4HSOOLNI3H0SW7BTJE; dropForeignKeyConstraint baseTableName=CLIENT...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('12.1.0-add-realm-localization-table','keycloak','META-INF/jpa-changelog-12.0.0.xml','2026-11-19 16:37:55',88,'EXECUTED','9:fffabce2bc01e1a8f5110d5278500065','createTable tableName=REALM_LOCALIZATIONS; addPrimaryKey tableName=REALM_LOCALIZATIONS','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('default-roles','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 16:37:55',89,'EXECUTED','9:fa8a5b5445e3857f4b010bafb5009957','addColumn tableName=REALM; customChange','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('default-roles-cleanup','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 16:37:55',90,'EXECUTED','9:67ac3241df9a8582d591c5ed87125f39','dropTable tableName=REALM_DEFAULT_ROLES; dropTable tableName=CLIENT_DEFAULT_ROLES','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('13.0.0-KEYCLOAK-16844','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 16:37:55',91,'EXECUTED','9:ad1194d66c937e3ffc82386c050ba089','createIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('map-remove-ri-13.0.0','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 16:37:55',92,'EXECUTED','9:d9be619d94af5a2f5d07b9f003543b91','dropForeignKeyConstraint baseTableName=DEFAULT_CLIENT_SCOPE, constraintName=FK_R_DEF_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SCOPE_CLIENT, constraintName=FK_C_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SC...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('13.0.0-KEYCLOAK-17992-drop-constraints','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 16:37:55',93,'MARK_RAN','9:544d201116a0fcc5a5da0925fbbc3bde','dropPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CLSCOPE_CL, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CL_CLSCOPE, tableName=CLIENT_SCOPE_CLIENT','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('13.0.0-increase-column-size-federated','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 16:37:55',94,'EXECUTED','9:43c0c1055b6761b4b3e89de76d612ccf','modifyDataType columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; modifyDataType columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('13.0.0-KEYCLOAK-17992-recreate-constraints','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 16:37:55',95,'MARK_RAN','9:8bd711fd0330f4fe980494ca43ab1139','addNotNullConstraint columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; addNotNullConstraint columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT; addPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; createIndex indexName=...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('json-string-accomodation-fixed','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 16:37:56',96,'EXECUTED','9:e07d2bc0970c348bb06fb63b1f82ddbf','addColumn tableName=REALM_ATTRIBUTE; update tableName=REALM_ATTRIBUTE; dropColumn columnName=VALUE, tableName=REALM_ATTRIBUTE; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=REALM_ATTRIBUTE','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('14.0.0-KEYCLOAK-11019','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 16:37:56',97,'EXECUTED','9:24fb8611e97f29989bea412aa38d12b7','createIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USER, tableName=OFFLINE_USER_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('14.0.0-KEYCLOAK-18286','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 16:37:56',98,'MARK_RAN','9:259f89014ce2506ee84740cbf7163aa7','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('14.0.0-KEYCLOAK-18286-revert','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 16:37:56',99,'MARK_RAN','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('14.0.0-KEYCLOAK-18286-supported-dbs','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 16:37:56',100,'EXECUTED','9:bd2bd0fc7768cf0845ac96a8786fa735','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('14.0.0-KEYCLOAK-18286-unsupported-dbs','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 16:37:56',101,'MARK_RAN','9:d3d977031d431db16e2c181ce49d73e9','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('KEYCLOAK-17267-add-index-to-user-attributes','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 16:37:56',102,'EXECUTED','9:0b305d8d1277f3a89a0a53a659ad274c','createIndex indexName=IDX_USER_ATTRIBUTE_NAME, tableName=USER_ATTRIBUTE','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('KEYCLOAK-18146-add-saml-art-binding-identifier','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 16:37:56',103,'EXECUTED','9:2c374ad2cdfe20e2905a84c8fac48460','customChange','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('15.0.0-KEYCLOAK-18467','keycloak','META-INF/jpa-changelog-15.0.0.xml','2026-11-19 16:37:56',104,'EXECUTED','9:47a760639ac597360a8219f5b768b4de','addColumn tableName=REALM_LOCALIZATIONS; update tableName=REALM_LOCALIZATIONS; dropColumn columnName=TEXTS, tableName=REALM_LOCALIZATIONS; renameColumn newColumnName=TEXTS, oldColumnName=TEXTS_NEW, tableName=REALM_LOCALIZATIONS; addNotNullConstrai...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('17.0.0-9562','keycloak','META-INF/jpa-changelog-17.0.0.xml','2026-11-19 16:37:56',105,'EXECUTED','9:a6272f0576727dd8cad2522335f5d99e','createIndex indexName=IDX_USER_SERVICE_ACCOUNT, tableName=USER_ENTITY','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('18.0.0-10625-IDX_ADMIN_EVENT_TIME','keycloak','META-INF/jpa-changelog-18.0.0.xml','2026-11-19 16:37:56',106,'EXECUTED','9:015479dbd691d9cc8669282f4828c41d','createIndex indexName=IDX_ADMIN_EVENT_TIME, tableName=ADMIN_EVENT_ENTITY','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('18.0.15-30992-index-consent','keycloak','META-INF/jpa-changelog-18.0.15.xml','2026-11-19 16:37:56',107,'EXECUTED','9:80071ede7a05604b1f4906f3bf3b00f0','createIndex indexName=IDX_USCONSENT_SCOPE_ID, tableName=USER_CONSENT_CLIENT_SCOPE','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('19.0.0-10135','keycloak','META-INF/jpa-changelog-19.0.0.xml','2026-11-19 16:37:56',108,'EXECUTED','9:9518e495fdd22f78ad6425cc30630221','customChange','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('20.0.0-12964-supported-dbs','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-19 16:37:56',109,'EXECUTED','9:f2e1331a71e0aa85e5608fe42f7f681c','createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('20.0.0-12964-unsupported-dbs','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-19 16:37:56',110,'MARK_RAN','9:1a6fcaa85e20bdeae0a9ce49b41946a5','createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('client-attributes-string-accomodation-fixed','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-19 16:37:56',111,'EXECUTED','9:3f332e13e90739ed0c35b0b25b7822ca','addColumn tableName=CLIENT_ATTRIBUTES; update tableName=CLIENT_ATTRIBUTES; dropColumn columnName=VALUE, tableName=CLIENT_ATTRIBUTES; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('21.0.2-17277','keycloak','META-INF/jpa-changelog-21.0.2.xml','2026-11-19 16:37:56',112,'EXECUTED','9:7ee1f7a3fb8f5588f171fb9a6ab623c0','customChange','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('21.1.0-19404','keycloak','META-INF/jpa-changelog-21.1.0.xml','2026-11-19 16:37:56',113,'EXECUTED','9:3d7e830b52f33676b9d64f7f2b2ea634','modifyDataType columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=LOGIC, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=POLICY_ENFORCE_MODE, tableName=RESOURCE_SERVER','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('21.1.0-19404-2','keycloak','META-INF/jpa-changelog-21.1.0.xml','2026-11-19 16:37:56',114,'MARK_RAN','9:627d032e3ef2c06c0e1f73d2ae25c26c','addColumn tableName=RESOURCE_SERVER_POLICY; update tableName=RESOURCE_SERVER_POLICY; dropColumn columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; renameColumn newColumnName=DECISION_STRATEGY, oldColumnName=DECISION_STRATEGY_NEW, tabl...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('22.0.0-17484-updated','keycloak','META-INF/jpa-changelog-22.0.0.xml','2026-11-19 16:37:56',115,'EXECUTED','9:90af0bfd30cafc17b9f4d6eccd92b8b3','customChange','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('22.0.5-24031','keycloak','META-INF/jpa-changelog-22.0.0.xml','2026-11-19 16:37:56',116,'MARK_RAN','9:a60d2d7b315ec2d3eba9e2f145f9df28','customChange','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('23.0.0-12062','keycloak','META-INF/jpa-changelog-23.0.0.xml','2026-11-19 16:37:56',117,'EXECUTED','9:2168fbe728fec46ae9baf15bf80927b8','addColumn tableName=COMPONENT_CONFIG; update tableName=COMPONENT_CONFIG; dropColumn columnName=VALUE, tableName=COMPONENT_CONFIG; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=COMPONENT_CONFIG','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('23.0.0-17258','keycloak','META-INF/jpa-changelog-23.0.0.xml','2026-11-19 16:37:56',118,'EXECUTED','9:36506d679a83bbfda85a27ea1864dca8','addColumn tableName=EVENT_ENTITY','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('24.0.0-9758','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 16:37:56',119,'EXECUTED','9:502c557a5189f600f0f445a9b49ebbce','addColumn tableName=USER_ATTRIBUTE; addColumn tableName=FED_USER_ATTRIBUTE; createIndex indexName=USER_ATTR_LONG_VALUES, tableName=USER_ATTRIBUTE; createIndex indexName=FED_USER_ATTR_LONG_VALUES, tableName=FED_USER_ATTRIBUTE; createIndex indexName...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('24.0.0-9758-2','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 16:37:56',120,'EXECUTED','9:bf0fdee10afdf597a987adbf291db7b2','customChange','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('24.0.0-26618-drop-index-if-present','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 16:37:56',121,'EXECUTED','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('24.0.0-26618-reindex','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 16:37:56',122,'EXECUTED','9:bd2bd0fc7768cf0845ac96a8786fa735','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('24.0.2-27228','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-19 16:37:56',123,'EXECUTED','9:eaee11f6b8aa25d2cc6a84fb86fc6238','customChange','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('24.0.2-27967-drop-index-if-present','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-19 16:37:56',124,'MARK_RAN','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('24.0.2-27967-reindex','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-19 16:37:56',125,'MARK_RAN','9:d3d977031d431db16e2c181ce49d73e9','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('25.0.0-28265-tables','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 16:37:56',126,'EXECUTED','9:deda2df035df23388af95bbd36c17cef','addColumn tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_CLIENT_SESSION','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('25.0.0-28265-index-creation','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 16:37:56',127,'EXECUTED','9:3e96709818458ae49f3c679ae58d263a','createIndex indexName=IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('25.0.0-28265-index-cleanup','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 16:37:56',128,'EXECUTED','9:8c0cfa341a0474385b324f5c4b2dfcc1','dropIndex indexName=IDX_OFFLINE_USS_CREATEDON, tableName=OFFLINE_USER_SESSION; dropIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION; dropIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION; dropIndex ...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('25.0.0-28265-index-2-mysql','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 16:37:56',129,'EXECUTED','9:b7ef76036d3126bb83c2423bf4d449d6','createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('25.0.0-28265-index-2-not-mysql','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 16:37:56',130,'MARK_RAN','9:23396cf51ab8bc1ae6f0cac7f9f6fcf7','createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('25.0.0-org','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 16:37:56',131,'EXECUTED','9:5c859965c2c9b9c72136c360649af157','createTable tableName=ORG; addUniqueConstraint constraintName=UK_ORG_NAME, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_GROUP, tableName=ORG; createTable tableName=ORG_DOMAIN','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('unique-consentuser','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 16:37:56',132,'MARK_RAN','9:5857626a2ea8767e9a6c66bf3a2cb32f','customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('unique-consentuser-mysql','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 16:37:56',133,'EXECUTED','9:b79478aad5adaa1bc428e31563f55e8e','customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...','',NULL,'4.25.1',NULL,NULL,'5106268816'),
('25.0.0-28861-index-creation','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 16:37:56',134,'EXECUTED','9:b9acb58ac958d9ada0fe12a5d4794ab1','createIndex indexName=IDX_PERM_TICKET_REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; createIndex indexName=IDX_PERM_TICKET_OWNER, tableName=RESOURCE_SERVER_PERM_TICKET','',NULL,'4.25.1',NULL,NULL,'5106268816');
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
('27e09499-db61-4b0e-9a2e-0af4dbdc35c5','0f7cabb3-3053-4de5-a8f3-ce33d3a82574',0),
('27e09499-db61-4b0e-9a2e-0af4dbdc35c5','25232dfa-7781-4a09-8500-6bb2cae95f81',1),
('27e09499-db61-4b0e-9a2e-0af4dbdc35c5','2df1fb41-6153-429c-9af4-cbde495b0cf5',1),
('27e09499-db61-4b0e-9a2e-0af4dbdc35c5','37dd13d5-b4a2-419b-ad63-f062e2c19eec',0),
('27e09499-db61-4b0e-9a2e-0af4dbdc35c5','73dd26eb-7762-42e9-8843-d88f165ab858',1),
('27e09499-db61-4b0e-9a2e-0af4dbdc35c5','7c8426cc-6059-4db1-bc58-ab4f2af256d7',1),
('27e09499-db61-4b0e-9a2e-0af4dbdc35c5','8382920d-d6c2-4422-9907-a172cec2fde9',0),
('27e09499-db61-4b0e-9a2e-0af4dbdc35c5','962577c6-c50d-4214-bfa3-42190f3b6249',1),
('27e09499-db61-4b0e-9a2e-0af4dbdc35c5','c18f243b-dee5-4c06-aa0f-b3bbaf5a706b',1),
('27e09499-db61-4b0e-9a2e-0af4dbdc35c5','d848e83f-013f-43ff-99bb-553913489361',0),
('27e09499-db61-4b0e-9a2e-0af4dbdc35c5','e3954eb9-6c63-4e7f-93ec-8c32c56230af',1);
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
('0999f4c0-eedc-49f0-92d1-30a262e79d5d','4651fd10-c8df-4ad4-af85-631a4e15c50f',1,'${role_view-users}','view-users','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','4651fd10-c8df-4ad4-af85-631a4e15c50f',NULL),
('0e27048c-627b-4c81-8e93-1fac7cdbb56e','ed011fe3-555a-4bd0-b782-dd4cf68e2e2c',1,'${role_delete-account}','delete-account','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','ed011fe3-555a-4bd0-b782-dd4cf68e2e2c',NULL),
('0f529a83-e280-4215-a0dc-567145fa085c','ed011fe3-555a-4bd0-b782-dd4cf68e2e2c',1,'${role_view-profile}','view-profile','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','ed011fe3-555a-4bd0-b782-dd4cf68e2e2c',NULL),
('0fd3c1e8-efb5-4661-826a-9b13630567ee','4651fd10-c8df-4ad4-af85-631a4e15c50f',1,'${role_query-groups}','query-groups','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','4651fd10-c8df-4ad4-af85-631a4e15c50f',NULL),
('1e64734f-6063-4932-b9f8-d2e22609b696','ed011fe3-555a-4bd0-b782-dd4cf68e2e2c',1,'${role_manage-account}','manage-account','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','ed011fe3-555a-4bd0-b782-dd4cf68e2e2c',NULL),
('2589db6a-0b28-47b5-8420-2cce5a1e14e7','4651fd10-c8df-4ad4-af85-631a4e15c50f',1,'${role_view-clients}','view-clients','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','4651fd10-c8df-4ad4-af85-631a4e15c50f',NULL),
('2a94e919-e4a5-4ea4-920f-68fb56c4c03f','ed011fe3-555a-4bd0-b782-dd4cf68e2e2c',1,'${role_view-groups}','view-groups','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','ed011fe3-555a-4bd0-b782-dd4cf68e2e2c',NULL),
('3495f158-fc86-4e15-9f30-affaefb5cf1e','4651fd10-c8df-4ad4-af85-631a4e15c50f',1,'${role_query-users}','query-users','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','4651fd10-c8df-4ad4-af85-631a4e15c50f',NULL),
('37e8f6c7-973d-49bb-9ae4-1e6336eb92ec','4651fd10-c8df-4ad4-af85-631a4e15c50f',1,'${role_manage-realm}','manage-realm','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','4651fd10-c8df-4ad4-af85-631a4e15c50f',NULL),
('481ea28a-cf55-4bed-a8f9-3af7f549e64c','4651fd10-c8df-4ad4-af85-631a4e15c50f',1,'${role_manage-identity-providers}','manage-identity-providers','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','4651fd10-c8df-4ad4-af85-631a4e15c50f',NULL),
('4ab88188-801b-448a-aae3-f0bcfac45c40','4651fd10-c8df-4ad4-af85-631a4e15c50f',1,'${role_manage-clients}','manage-clients','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','4651fd10-c8df-4ad4-af85-631a4e15c50f',NULL),
('587cf56d-4820-4377-9b9f-5eb01a58c142','4651fd10-c8df-4ad4-af85-631a4e15c50f',1,'${role_view-identity-providers}','view-identity-providers','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','4651fd10-c8df-4ad4-af85-631a4e15c50f',NULL),
('5ac5dd38-8b73-4c48-a418-013f6d261547','ed011fe3-555a-4bd0-b782-dd4cf68e2e2c',1,'${role_manage-account-links}','manage-account-links','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','ed011fe3-555a-4bd0-b782-dd4cf68e2e2c',NULL),
('5df45ff6-e107-47bb-bd3a-bab01d705e18','ed011fe3-555a-4bd0-b782-dd4cf68e2e2c',1,'${role_view-applications}','view-applications','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','ed011fe3-555a-4bd0-b782-dd4cf68e2e2c',NULL),
('62b40a15-eaff-4f8c-b96f-a6e374bcc584','4651fd10-c8df-4ad4-af85-631a4e15c50f',1,'${role_manage-users}','manage-users','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','4651fd10-c8df-4ad4-af85-631a4e15c50f',NULL),
('6e5c54b3-3418-406b-9a96-c01f32f41dc1','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',0,'${role_create-realm}','create-realm','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',NULL,NULL),
('6e603cb4-14ba-40db-b972-77b834bfb3a8','4651fd10-c8df-4ad4-af85-631a4e15c50f',1,'${role_create-client}','create-client','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','4651fd10-c8df-4ad4-af85-631a4e15c50f',NULL),
('72ff22e3-e67e-4773-a7ad-34ca01572319','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',0,'${role_offline-access}','offline_access','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',NULL,NULL),
('7b7a8650-a87d-46bf-9c14-057a2732115b','4651fd10-c8df-4ad4-af85-631a4e15c50f',1,'${role_manage-events}','manage-events','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','4651fd10-c8df-4ad4-af85-631a4e15c50f',NULL),
('7fd54bac-8acd-494c-bfc8-5d88e8e45de3','4651fd10-c8df-4ad4-af85-631a4e15c50f',1,'${role_view-authorization}','view-authorization','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','4651fd10-c8df-4ad4-af85-631a4e15c50f',NULL),
('85ab82e7-0b34-41f1-bcfb-33e3fc5f0a13','4651fd10-c8df-4ad4-af85-631a4e15c50f',1,'${role_manage-authorization}','manage-authorization','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','4651fd10-c8df-4ad4-af85-631a4e15c50f',NULL),
('924a9e08-4703-4d4a-8f0b-9e3764e75b7a','4651fd10-c8df-4ad4-af85-631a4e15c50f',1,'${role_query-realms}','query-realms','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','4651fd10-c8df-4ad4-af85-631a4e15c50f',NULL),
('94e94488-8a5f-482e-bad8-c39004c3fb9a','ed011fe3-555a-4bd0-b782-dd4cf68e2e2c',1,'${role_view-consent}','view-consent','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','ed011fe3-555a-4bd0-b782-dd4cf68e2e2c',NULL),
('afd464af-7b73-4e5d-b2a9-d4bd5c62a9e2','ac100b4e-8d3e-439b-89cd-d2e7d73275d3',1,'${role_read-token}','read-token','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','ac100b4e-8d3e-439b-89cd-d2e7d73275d3',NULL),
('b0ef77f9-a067-404b-9e07-a490a1ad1595','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',0,'${role_admin}','admin','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',NULL,NULL),
('b976fc44-d118-4c97-b676-2ddee4818445','4651fd10-c8df-4ad4-af85-631a4e15c50f',1,'${role_view-events}','view-events','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','4651fd10-c8df-4ad4-af85-631a4e15c50f',NULL),
('ba3f37f3-e6a7-4437-82b2-9f493bdf2a41','4651fd10-c8df-4ad4-af85-631a4e15c50f',1,'${role_query-clients}','query-clients','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','4651fd10-c8df-4ad4-af85-631a4e15c50f',NULL),
('c85e719a-2aea-4c36-b776-dccb3de23ad5','4651fd10-c8df-4ad4-af85-631a4e15c50f',1,'${role_impersonation}','impersonation','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','4651fd10-c8df-4ad4-af85-631a4e15c50f',NULL),
('cf62443a-db8b-42eb-805d-17b7a92d59bb','4651fd10-c8df-4ad4-af85-631a4e15c50f',1,'${role_view-realm}','view-realm','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','4651fd10-c8df-4ad4-af85-631a4e15c50f',NULL),
('d3da92d3-1ebe-4016-ade4-d434cf509d32','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',0,'${role_default-roles}','default-roles-master','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',NULL,NULL),
('e1454f0e-957f-4d7c-9bdd-6540d9c98a07','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',0,'${role_uma_authorization}','uma_authorization','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',NULL,NULL),
('e6f04e0d-857d-4660-9551-a5f4f926f5d5','ed011fe3-555a-4bd0-b782-dd4cf68e2e2c',1,'${role_manage-consent}','manage-consent','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','ed011fe3-555a-4bd0-b782-dd4cf68e2e2c',NULL);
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
('7ig10','25.0.6',1795106277);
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
  PRIMARY KEY (`USER_SESSION_ID`,`CLIENT_ID`,`CLIENT_STORAGE_PROVIDER`,`EXTERNAL_CLIENT_ID`,`OFFLINE_FLAG`),
  KEY `IDX_US_SESS_ID_ON_CL_SESS` (`USER_SESSION_ID`)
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
  `ENABLED` tinyint(4) NOT NULL,
  `REALM_ID` varchar(255) NOT NULL,
  `GROUP_ID` varchar(255) NOT NULL,
  `NAME` varchar(255) NOT NULL,
  `DESCRIPTION` text DEFAULT NULL,
  PRIMARY KEY (`ID`),
  UNIQUE KEY `UK_ORG_NAME` (`REALM_ID`,`NAME`),
  UNIQUE KEY `UK_ORG_GROUP` (`GROUP_ID`)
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
  `VERIFIED` tinyint(4) NOT NULL,
  `ORG_ID` varchar(255) NOT NULL,
  PRIMARY KEY (`ID`,`NAME`)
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
('03510d95-77e5-4d92-bcb0-46064344c25d','locale','openid-connect','oidc-usermodel-attribute-mapper',NULL,'25232dfa-7781-4a09-8500-6bb2cae95f81'),
('06d5f55b-a755-4dac-adb3-965dfca521ef','email verified','openid-connect','oidc-usermodel-property-mapper',NULL,'7c8426cc-6059-4db1-bc58-ab4f2af256d7'),
('12e3c2df-d030-4616-a88b-9cf86ace90e4','full name','openid-connect','oidc-full-name-mapper',NULL,'25232dfa-7781-4a09-8500-6bb2cae95f81'),
('17cdd804-0bbb-4cf0-8430-a4e4306d64cb','picture','openid-connect','oidc-usermodel-attribute-mapper',NULL,'25232dfa-7781-4a09-8500-6bb2cae95f81'),
('1d3d435b-4329-4157-8198-03b3e188b32d','address','openid-connect','oidc-address-mapper',NULL,'d848e83f-013f-43ff-99bb-553913489361'),
('1dda4491-be03-442d-9f01-bc2323867ae9','username','openid-connect','oidc-usermodel-attribute-mapper',NULL,'25232dfa-7781-4a09-8500-6bb2cae95f81'),
('1e119471-8086-4e4f-a931-905c1dc64aaa','profile','openid-connect','oidc-usermodel-attribute-mapper',NULL,'25232dfa-7781-4a09-8500-6bb2cae95f81'),
('2778c777-35a9-4f47-bead-62dbfc75ff08','given name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'25232dfa-7781-4a09-8500-6bb2cae95f81'),
('317e8ec5-8463-42b3-8709-ed6a77e9e25c','auth_time','openid-connect','oidc-usersessionmodel-note-mapper',NULL,'e3954eb9-6c63-4e7f-93ec-8c32c56230af'),
('3426bef1-e15b-4ae2-beb2-eba5ac4cd6da','website','openid-connect','oidc-usermodel-attribute-mapper',NULL,'25232dfa-7781-4a09-8500-6bb2cae95f81'),
('685d5dde-e08c-4091-ba7b-22d91c8dc882','birthdate','openid-connect','oidc-usermodel-attribute-mapper',NULL,'25232dfa-7781-4a09-8500-6bb2cae95f81'),
('68a0abad-064d-45c2-b325-c3389ab613ca','locale','openid-connect','oidc-usermodel-attribute-mapper','aac0c657-f3c7-4847-bf0a-c13935bb7714',NULL),
('69bad720-1c3e-4059-a2b3-3d93504bc1d0','realm roles','openid-connect','oidc-usermodel-realm-role-mapper',NULL,'73dd26eb-7762-42e9-8843-d88f165ab858'),
('6cab05e6-2afb-4a21-b35c-abb642e0ce2d','gender','openid-connect','oidc-usermodel-attribute-mapper',NULL,'25232dfa-7781-4a09-8500-6bb2cae95f81'),
('6de7def4-96c4-4c4e-9c9e-ca2e04ec69bc','audience resolve','openid-connect','oidc-audience-resolve-mapper','593e4634-8173-47ba-bf9c-966656b54011',NULL),
('7f5ce1fc-e3ff-4beb-9504-aee8039dd64f','sub','openid-connect','oidc-sub-mapper',NULL,'e3954eb9-6c63-4e7f-93ec-8c32c56230af'),
('89c2d1f1-c85e-44e6-8678-a83f5a57e701','audience resolve','openid-connect','oidc-audience-resolve-mapper',NULL,'73dd26eb-7762-42e9-8843-d88f165ab858'),
('8d142da1-b578-413a-a996-9588188056ec','family name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'25232dfa-7781-4a09-8500-6bb2cae95f81'),
('908d5404-42b0-4d2b-ac79-0a916e4252ff','groups','openid-connect','oidc-usermodel-realm-role-mapper',NULL,'8382920d-d6c2-4422-9907-a172cec2fde9'),
('965cdbdd-2597-4e37-aeeb-e13650f955c1','email','openid-connect','oidc-usermodel-attribute-mapper',NULL,'7c8426cc-6059-4db1-bc58-ab4f2af256d7'),
('99dc56b7-7691-4339-9122-69bb71a4ea3c','acr loa level','openid-connect','oidc-acr-mapper',NULL,'c18f243b-dee5-4c06-aa0f-b3bbaf5a706b'),
('a4d568b9-58e8-468d-b4e3-6ad93e4d4a4a','client roles','openid-connect','oidc-usermodel-client-role-mapper',NULL,'73dd26eb-7762-42e9-8843-d88f165ab858'),
('b6e9debc-106b-4d12-b2bd-9d31b3b3f885','allowed web origins','openid-connect','oidc-allowed-origins-mapper',NULL,'962577c6-c50d-4214-bfa3-42190f3b6249'),
('bde6bdd8-daf2-4cbb-9bd7-525c746163e5','phone number','openid-connect','oidc-usermodel-attribute-mapper',NULL,'0f7cabb3-3053-4de5-a8f3-ce33d3a82574'),
('befae89d-ecac-4682-8b5f-5480f41adba7','upn','openid-connect','oidc-usermodel-attribute-mapper',NULL,'8382920d-d6c2-4422-9907-a172cec2fde9'),
('c10cc2c5-0306-4c36-a28d-a8b058bb382a','zoneinfo','openid-connect','oidc-usermodel-attribute-mapper',NULL,'25232dfa-7781-4a09-8500-6bb2cae95f81'),
('c41c18c6-5a56-4031-8b34-78184d370591','nickname','openid-connect','oidc-usermodel-attribute-mapper',NULL,'25232dfa-7781-4a09-8500-6bb2cae95f81'),
('d33534cc-869b-4539-93d6-ebcd6cc8195f','middle name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'25232dfa-7781-4a09-8500-6bb2cae95f81'),
('e0d939b4-d659-4e84-9c58-4a1abe4263d0','phone number verified','openid-connect','oidc-usermodel-attribute-mapper',NULL,'0f7cabb3-3053-4de5-a8f3-ce33d3a82574'),
('e421ef29-6612-4a83-8996-a6595f74c945','role list','saml','saml-role-list-mapper',NULL,'2df1fb41-6153-429c-9af4-cbde495b0cf5'),
('ee0b634a-ad52-4c3d-ac65-581f4cb69e20','updated at','openid-connect','oidc-usermodel-attribute-mapper',NULL,'25232dfa-7781-4a09-8500-6bb2cae95f81');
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
('03510d95-77e5-4d92-bcb0-46064344c25d','true','access.token.claim'),
('03510d95-77e5-4d92-bcb0-46064344c25d','locale','claim.name'),
('03510d95-77e5-4d92-bcb0-46064344c25d','true','id.token.claim'),
('03510d95-77e5-4d92-bcb0-46064344c25d','true','introspection.token.claim'),
('03510d95-77e5-4d92-bcb0-46064344c25d','String','jsonType.label'),
('03510d95-77e5-4d92-bcb0-46064344c25d','locale','user.attribute'),
('03510d95-77e5-4d92-bcb0-46064344c25d','true','userinfo.token.claim'),
('06d5f55b-a755-4dac-adb3-965dfca521ef','true','access.token.claim'),
('06d5f55b-a755-4dac-adb3-965dfca521ef','email_verified','claim.name'),
('06d5f55b-a755-4dac-adb3-965dfca521ef','true','id.token.claim'),
('06d5f55b-a755-4dac-adb3-965dfca521ef','true','introspection.token.claim'),
('06d5f55b-a755-4dac-adb3-965dfca521ef','boolean','jsonType.label'),
('06d5f55b-a755-4dac-adb3-965dfca521ef','emailVerified','user.attribute'),
('06d5f55b-a755-4dac-adb3-965dfca521ef','true','userinfo.token.claim'),
('12e3c2df-d030-4616-a88b-9cf86ace90e4','true','access.token.claim'),
('12e3c2df-d030-4616-a88b-9cf86ace90e4','true','id.token.claim'),
('12e3c2df-d030-4616-a88b-9cf86ace90e4','true','introspection.token.claim'),
('12e3c2df-d030-4616-a88b-9cf86ace90e4','true','userinfo.token.claim'),
('17cdd804-0bbb-4cf0-8430-a4e4306d64cb','true','access.token.claim'),
('17cdd804-0bbb-4cf0-8430-a4e4306d64cb','picture','claim.name'),
('17cdd804-0bbb-4cf0-8430-a4e4306d64cb','true','id.token.claim'),
('17cdd804-0bbb-4cf0-8430-a4e4306d64cb','true','introspection.token.claim'),
('17cdd804-0bbb-4cf0-8430-a4e4306d64cb','String','jsonType.label'),
('17cdd804-0bbb-4cf0-8430-a4e4306d64cb','picture','user.attribute'),
('17cdd804-0bbb-4cf0-8430-a4e4306d64cb','true','userinfo.token.claim'),
('1d3d435b-4329-4157-8198-03b3e188b32d','true','access.token.claim'),
('1d3d435b-4329-4157-8198-03b3e188b32d','true','id.token.claim'),
('1d3d435b-4329-4157-8198-03b3e188b32d','true','introspection.token.claim'),
('1d3d435b-4329-4157-8198-03b3e188b32d','country','user.attribute.country'),
('1d3d435b-4329-4157-8198-03b3e188b32d','formatted','user.attribute.formatted'),
('1d3d435b-4329-4157-8198-03b3e188b32d','locality','user.attribute.locality'),
('1d3d435b-4329-4157-8198-03b3e188b32d','postal_code','user.attribute.postal_code'),
('1d3d435b-4329-4157-8198-03b3e188b32d','region','user.attribute.region'),
('1d3d435b-4329-4157-8198-03b3e188b32d','street','user.attribute.street'),
('1d3d435b-4329-4157-8198-03b3e188b32d','true','userinfo.token.claim'),
('1dda4491-be03-442d-9f01-bc2323867ae9','true','access.token.claim'),
('1dda4491-be03-442d-9f01-bc2323867ae9','preferred_username','claim.name'),
('1dda4491-be03-442d-9f01-bc2323867ae9','true','id.token.claim'),
('1dda4491-be03-442d-9f01-bc2323867ae9','true','introspection.token.claim'),
('1dda4491-be03-442d-9f01-bc2323867ae9','String','jsonType.label'),
('1dda4491-be03-442d-9f01-bc2323867ae9','username','user.attribute'),
('1dda4491-be03-442d-9f01-bc2323867ae9','true','userinfo.token.claim'),
('1e119471-8086-4e4f-a931-905c1dc64aaa','true','access.token.claim'),
('1e119471-8086-4e4f-a931-905c1dc64aaa','profile','claim.name'),
('1e119471-8086-4e4f-a931-905c1dc64aaa','true','id.token.claim'),
('1e119471-8086-4e4f-a931-905c1dc64aaa','true','introspection.token.claim'),
('1e119471-8086-4e4f-a931-905c1dc64aaa','String','jsonType.label'),
('1e119471-8086-4e4f-a931-905c1dc64aaa','profile','user.attribute'),
('1e119471-8086-4e4f-a931-905c1dc64aaa','true','userinfo.token.claim'),
('2778c777-35a9-4f47-bead-62dbfc75ff08','true','access.token.claim'),
('2778c777-35a9-4f47-bead-62dbfc75ff08','given_name','claim.name'),
('2778c777-35a9-4f47-bead-62dbfc75ff08','true','id.token.claim'),
('2778c777-35a9-4f47-bead-62dbfc75ff08','true','introspection.token.claim'),
('2778c777-35a9-4f47-bead-62dbfc75ff08','String','jsonType.label'),
('2778c777-35a9-4f47-bead-62dbfc75ff08','firstName','user.attribute'),
('2778c777-35a9-4f47-bead-62dbfc75ff08','true','userinfo.token.claim'),
('317e8ec5-8463-42b3-8709-ed6a77e9e25c','true','access.token.claim'),
('317e8ec5-8463-42b3-8709-ed6a77e9e25c','auth_time','claim.name'),
('317e8ec5-8463-42b3-8709-ed6a77e9e25c','true','id.token.claim'),
('317e8ec5-8463-42b3-8709-ed6a77e9e25c','true','introspection.token.claim'),
('317e8ec5-8463-42b3-8709-ed6a77e9e25c','long','jsonType.label'),
('317e8ec5-8463-42b3-8709-ed6a77e9e25c','AUTH_TIME','user.session.note'),
('3426bef1-e15b-4ae2-beb2-eba5ac4cd6da','true','access.token.claim'),
('3426bef1-e15b-4ae2-beb2-eba5ac4cd6da','website','claim.name'),
('3426bef1-e15b-4ae2-beb2-eba5ac4cd6da','true','id.token.claim'),
('3426bef1-e15b-4ae2-beb2-eba5ac4cd6da','true','introspection.token.claim'),
('3426bef1-e15b-4ae2-beb2-eba5ac4cd6da','String','jsonType.label'),
('3426bef1-e15b-4ae2-beb2-eba5ac4cd6da','website','user.attribute'),
('3426bef1-e15b-4ae2-beb2-eba5ac4cd6da','true','userinfo.token.claim'),
('685d5dde-e08c-4091-ba7b-22d91c8dc882','true','access.token.claim'),
('685d5dde-e08c-4091-ba7b-22d91c8dc882','birthdate','claim.name'),
('685d5dde-e08c-4091-ba7b-22d91c8dc882','true','id.token.claim'),
('685d5dde-e08c-4091-ba7b-22d91c8dc882','true','introspection.token.claim'),
('685d5dde-e08c-4091-ba7b-22d91c8dc882','String','jsonType.label'),
('685d5dde-e08c-4091-ba7b-22d91c8dc882','birthdate','user.attribute'),
('685d5dde-e08c-4091-ba7b-22d91c8dc882','true','userinfo.token.claim'),
('68a0abad-064d-45c2-b325-c3389ab613ca','true','access.token.claim'),
('68a0abad-064d-45c2-b325-c3389ab613ca','locale','claim.name'),
('68a0abad-064d-45c2-b325-c3389ab613ca','true','id.token.claim'),
('68a0abad-064d-45c2-b325-c3389ab613ca','true','introspection.token.claim'),
('68a0abad-064d-45c2-b325-c3389ab613ca','String','jsonType.label'),
('68a0abad-064d-45c2-b325-c3389ab613ca','locale','user.attribute'),
('68a0abad-064d-45c2-b325-c3389ab613ca','true','userinfo.token.claim'),
('69bad720-1c3e-4059-a2b3-3d93504bc1d0','true','access.token.claim'),
('69bad720-1c3e-4059-a2b3-3d93504bc1d0','realm_access.roles','claim.name'),
('69bad720-1c3e-4059-a2b3-3d93504bc1d0','true','introspection.token.claim'),
('69bad720-1c3e-4059-a2b3-3d93504bc1d0','String','jsonType.label'),
('69bad720-1c3e-4059-a2b3-3d93504bc1d0','true','multivalued'),
('69bad720-1c3e-4059-a2b3-3d93504bc1d0','foo','user.attribute'),
('6cab05e6-2afb-4a21-b35c-abb642e0ce2d','true','access.token.claim'),
('6cab05e6-2afb-4a21-b35c-abb642e0ce2d','gender','claim.name'),
('6cab05e6-2afb-4a21-b35c-abb642e0ce2d','true','id.token.claim'),
('6cab05e6-2afb-4a21-b35c-abb642e0ce2d','true','introspection.token.claim'),
('6cab05e6-2afb-4a21-b35c-abb642e0ce2d','String','jsonType.label'),
('6cab05e6-2afb-4a21-b35c-abb642e0ce2d','gender','user.attribute'),
('6cab05e6-2afb-4a21-b35c-abb642e0ce2d','true','userinfo.token.claim'),
('7f5ce1fc-e3ff-4beb-9504-aee8039dd64f','true','access.token.claim'),
('7f5ce1fc-e3ff-4beb-9504-aee8039dd64f','true','introspection.token.claim'),
('89c2d1f1-c85e-44e6-8678-a83f5a57e701','true','access.token.claim'),
('89c2d1f1-c85e-44e6-8678-a83f5a57e701','true','introspection.token.claim'),
('8d142da1-b578-413a-a996-9588188056ec','true','access.token.claim'),
('8d142da1-b578-413a-a996-9588188056ec','family_name','claim.name'),
('8d142da1-b578-413a-a996-9588188056ec','true','id.token.claim'),
('8d142da1-b578-413a-a996-9588188056ec','true','introspection.token.claim'),
('8d142da1-b578-413a-a996-9588188056ec','String','jsonType.label'),
('8d142da1-b578-413a-a996-9588188056ec','lastName','user.attribute'),
('8d142da1-b578-413a-a996-9588188056ec','true','userinfo.token.claim'),
('908d5404-42b0-4d2b-ac79-0a916e4252ff','true','access.token.claim'),
('908d5404-42b0-4d2b-ac79-0a916e4252ff','groups','claim.name'),
('908d5404-42b0-4d2b-ac79-0a916e4252ff','true','id.token.claim'),
('908d5404-42b0-4d2b-ac79-0a916e4252ff','true','introspection.token.claim'),
('908d5404-42b0-4d2b-ac79-0a916e4252ff','String','jsonType.label'),
('908d5404-42b0-4d2b-ac79-0a916e4252ff','true','multivalued'),
('908d5404-42b0-4d2b-ac79-0a916e4252ff','foo','user.attribute'),
('965cdbdd-2597-4e37-aeeb-e13650f955c1','true','access.token.claim'),
('965cdbdd-2597-4e37-aeeb-e13650f955c1','email','claim.name'),
('965cdbdd-2597-4e37-aeeb-e13650f955c1','true','id.token.claim'),
('965cdbdd-2597-4e37-aeeb-e13650f955c1','true','introspection.token.claim'),
('965cdbdd-2597-4e37-aeeb-e13650f955c1','String','jsonType.label'),
('965cdbdd-2597-4e37-aeeb-e13650f955c1','email','user.attribute'),
('965cdbdd-2597-4e37-aeeb-e13650f955c1','true','userinfo.token.claim'),
('99dc56b7-7691-4339-9122-69bb71a4ea3c','true','access.token.claim'),
('99dc56b7-7691-4339-9122-69bb71a4ea3c','true','id.token.claim'),
('99dc56b7-7691-4339-9122-69bb71a4ea3c','true','introspection.token.claim'),
('a4d568b9-58e8-468d-b4e3-6ad93e4d4a4a','true','access.token.claim'),
('a4d568b9-58e8-468d-b4e3-6ad93e4d4a4a','resource_access.${client_id}.roles','claim.name'),
('a4d568b9-58e8-468d-b4e3-6ad93e4d4a4a','true','introspection.token.claim'),
('a4d568b9-58e8-468d-b4e3-6ad93e4d4a4a','String','jsonType.label'),
('a4d568b9-58e8-468d-b4e3-6ad93e4d4a4a','true','multivalued'),
('a4d568b9-58e8-468d-b4e3-6ad93e4d4a4a','foo','user.attribute'),
('b6e9debc-106b-4d12-b2bd-9d31b3b3f885','true','access.token.claim'),
('b6e9debc-106b-4d12-b2bd-9d31b3b3f885','true','introspection.token.claim'),
('bde6bdd8-daf2-4cbb-9bd7-525c746163e5','true','access.token.claim'),
('bde6bdd8-daf2-4cbb-9bd7-525c746163e5','phone_number','claim.name'),
('bde6bdd8-daf2-4cbb-9bd7-525c746163e5','true','id.token.claim'),
('bde6bdd8-daf2-4cbb-9bd7-525c746163e5','true','introspection.token.claim'),
('bde6bdd8-daf2-4cbb-9bd7-525c746163e5','String','jsonType.label'),
('bde6bdd8-daf2-4cbb-9bd7-525c746163e5','phoneNumber','user.attribute'),
('bde6bdd8-daf2-4cbb-9bd7-525c746163e5','true','userinfo.token.claim'),
('befae89d-ecac-4682-8b5f-5480f41adba7','true','access.token.claim'),
('befae89d-ecac-4682-8b5f-5480f41adba7','upn','claim.name'),
('befae89d-ecac-4682-8b5f-5480f41adba7','true','id.token.claim'),
('befae89d-ecac-4682-8b5f-5480f41adba7','true','introspection.token.claim'),
('befae89d-ecac-4682-8b5f-5480f41adba7','String','jsonType.label'),
('befae89d-ecac-4682-8b5f-5480f41adba7','username','user.attribute'),
('befae89d-ecac-4682-8b5f-5480f41adba7','true','userinfo.token.claim'),
('c10cc2c5-0306-4c36-a28d-a8b058bb382a','true','access.token.claim'),
('c10cc2c5-0306-4c36-a28d-a8b058bb382a','zoneinfo','claim.name'),
('c10cc2c5-0306-4c36-a28d-a8b058bb382a','true','id.token.claim'),
('c10cc2c5-0306-4c36-a28d-a8b058bb382a','true','introspection.token.claim'),
('c10cc2c5-0306-4c36-a28d-a8b058bb382a','String','jsonType.label'),
('c10cc2c5-0306-4c36-a28d-a8b058bb382a','zoneinfo','user.attribute'),
('c10cc2c5-0306-4c36-a28d-a8b058bb382a','true','userinfo.token.claim'),
('c41c18c6-5a56-4031-8b34-78184d370591','true','access.token.claim'),
('c41c18c6-5a56-4031-8b34-78184d370591','nickname','claim.name'),
('c41c18c6-5a56-4031-8b34-78184d370591','true','id.token.claim'),
('c41c18c6-5a56-4031-8b34-78184d370591','true','introspection.token.claim'),
('c41c18c6-5a56-4031-8b34-78184d370591','String','jsonType.label'),
('c41c18c6-5a56-4031-8b34-78184d370591','nickname','user.attribute'),
('c41c18c6-5a56-4031-8b34-78184d370591','true','userinfo.token.claim'),
('d33534cc-869b-4539-93d6-ebcd6cc8195f','true','access.token.claim'),
('d33534cc-869b-4539-93d6-ebcd6cc8195f','middle_name','claim.name'),
('d33534cc-869b-4539-93d6-ebcd6cc8195f','true','id.token.claim'),
('d33534cc-869b-4539-93d6-ebcd6cc8195f','true','introspection.token.claim'),
('d33534cc-869b-4539-93d6-ebcd6cc8195f','String','jsonType.label'),
('d33534cc-869b-4539-93d6-ebcd6cc8195f','middleName','user.attribute'),
('d33534cc-869b-4539-93d6-ebcd6cc8195f','true','userinfo.token.claim'),
('e0d939b4-d659-4e84-9c58-4a1abe4263d0','true','access.token.claim'),
('e0d939b4-d659-4e84-9c58-4a1abe4263d0','phone_number_verified','claim.name'),
('e0d939b4-d659-4e84-9c58-4a1abe4263d0','true','id.token.claim'),
('e0d939b4-d659-4e84-9c58-4a1abe4263d0','true','introspection.token.claim'),
('e0d939b4-d659-4e84-9c58-4a1abe4263d0','boolean','jsonType.label'),
('e0d939b4-d659-4e84-9c58-4a1abe4263d0','phoneNumberVerified','user.attribute'),
('e0d939b4-d659-4e84-9c58-4a1abe4263d0','true','userinfo.token.claim'),
('e421ef29-6612-4a83-8996-a6595f74c945','Role','attribute.name'),
('e421ef29-6612-4a83-8996-a6595f74c945','Basic','attribute.nameformat'),
('e421ef29-6612-4a83-8996-a6595f74c945','false','single'),
('ee0b634a-ad52-4c3d-ac65-581f4cb69e20','true','access.token.claim'),
('ee0b634a-ad52-4c3d-ac65-581f4cb69e20','updated_at','claim.name'),
('ee0b634a-ad52-4c3d-ac65-581f4cb69e20','true','id.token.claim'),
('ee0b634a-ad52-4c3d-ac65-581f4cb69e20','true','introspection.token.claim'),
('ee0b634a-ad52-4c3d-ac65-581f4cb69e20','long','jsonType.label'),
('ee0b634a-ad52-4c3d-ac65-581f4cb69e20','updatedAt','user.attribute'),
('ee0b634a-ad52-4c3d-ac65-581f4cb69e20','true','userinfo.token.claim');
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
('27e09499-db61-4b0e-9a2e-0af4dbdc35c5',60,300,60,NULL,NULL,NULL,1,0,0,NULL,'master',0,NULL,0,0,0,0,'EXTERNAL',1800,36000,0,0,'4651fd10-c8df-4ad4-af85-631a4e15c50f',1800,0,NULL,0,0,0,0,0,1,30,6,'HmacSHA1','totp','955a5f89-c53b-47b8-8656-2acf56425407','3523ae71-775c-422a-888e-7b576cb32525','66e70738-5fd0-4e4c-88f2-ab8e8f45b211','742c72e1-78e5-4a8c-b029-a636393e6bc2','d70327c3-ea95-4575-ae2d-4ca2232cfe32',2592000,0,900,1,0,'95c70f88-95a7-45ee-bfb7-aff2b00dd15b',0,0,0,0,'d3da92d3-1ebe-4016-ade4-d434cf509d32');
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
('_browser_header.contentSecurityPolicy','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','frame-src \'self\'; frame-ancestors \'self\'; object-src \'none\';'),
('_browser_header.contentSecurityPolicyReportOnly','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',''),
('_browser_header.referrerPolicy','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','no-referrer'),
('_browser_header.strictTransportSecurity','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','max-age=31536000; includeSubDomains'),
('_browser_header.xContentTypeOptions','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','nosniff'),
('_browser_header.xFrameOptions','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','SAMEORIGIN'),
('_browser_header.xRobotsTag','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','none'),
('_browser_header.xXSSProtection','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','1; mode=block'),
('bruteForceProtected','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','false'),
('defaultSignatureAlgorithm','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','RS256'),
('displayName','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','Keycloak'),
('displayNameHtml','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','<div class=\"kc-logo-text\"><span>Keycloak</span></div>'),
('failureFactor','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','30'),
('firstBrokerLoginFlowId','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','fe06b69e-e569-40f6-9f6a-266d72e4bd5f'),
('maxDeltaTimeSeconds','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','43200'),
('maxFailureWaitSeconds','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','900'),
('maxTemporaryLockouts','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','0'),
('minimumQuickLoginWaitSeconds','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','60'),
('offlineSessionMaxLifespan','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','5184000'),
('offlineSessionMaxLifespanEnabled','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','false'),
('permanentLockout','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','false'),
('quickLoginCheckMilliSeconds','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','1000'),
('realmReusableOtpCode','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','false'),
('waitIncrementSeconds','27e09499-db61-4b0e-9a2e-0af4dbdc35c5','60');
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
('27e09499-db61-4b0e-9a2e-0af4dbdc35c5','jboss-logging');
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
('password','password',1,1,'27e09499-db61-4b0e-9a2e-0af4dbdc35c5');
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
('593e4634-8173-47ba-bf9c-966656b54011','/realms/master/account/*'),
('aac0c657-f3c7-4847-bf0a-c13935bb7714','/admin/master/console/*'),
('ed011fe3-555a-4bd0-b782-dd4cf68e2e2c','/realms/master/account/*');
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
('04b93f3d-ba1d-48cb-bdef-db1003ed5cc0','webauthn-register','Webauthn Register','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',1,0,'webauthn-register',70),
('08819e1d-8635-4ae8-9ca0-3b5e1e3ba643','UPDATE_PASSWORD','Update Password','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',1,0,'UPDATE_PASSWORD',30),
('53b9cf0e-1d34-4198-8e14-20f85c5d3ae2','webauthn-register-passwordless','Webauthn Register Passwordless','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',1,0,'webauthn-register-passwordless',80),
('6b5e4aae-b8f5-4088-b07b-4ff2836619a9','delete_account','Delete Account','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',0,0,'delete_account',60),
('812f9b4b-15fd-400e-9458-b38d5e27f279','update_user_locale','Update User Locale','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',1,0,'update_user_locale',1000),
('860552aa-8053-4e2f-a5f3-d2d94da7c6f7','VERIFY_PROFILE','Verify Profile','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',1,0,'VERIFY_PROFILE',90),
('8ab678fb-3355-4b62-af7f-220b369c3797','CONFIGURE_TOTP','Configure OTP','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',1,0,'CONFIGURE_TOTP',10),
('8b48ffe4-80b8-459b-8c27-882651b48f6e','TERMS_AND_CONDITIONS','Terms and Conditions','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',0,0,'TERMS_AND_CONDITIONS',20),
('8e3ca658-e81c-4817-9b03-e25a95d854a0','delete_credential','Delete Credential','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',1,0,'delete_credential',100),
('a2506c5c-30bf-438c-8652-983aa999a854','UPDATE_PROFILE','Update Profile','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',1,0,'UPDATE_PROFILE',40),
('d3105670-990a-4dc6-9256-248ea1e59144','VERIFY_EMAIL','Verify Email','27e09499-db61-4b0e-9a2e-0af4dbdc35c5',1,0,'VERIFY_EMAIL',50);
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
('593e4634-8173-47ba-bf9c-966656b54011','1e64734f-6063-4932-b9f8-d2e22609b696'),
('593e4634-8173-47ba-bf9c-966656b54011','2a94e919-e4a5-4ea4-920f-68fb56c4c03f');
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
('aac0c657-f3c7-4847-bf0a-c13935bb7714','+');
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

-- Dump completed on 2026-11-19 16:38:10
