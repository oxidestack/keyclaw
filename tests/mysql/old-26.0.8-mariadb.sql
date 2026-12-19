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
('02326f7e-e0a9-4d8e-b393-2004b65c81ba',NULL,'docker-http-basic-authenticator','568d1ac1-290e-4cea-9264-ed53ab1734d7','2f4289f5-50f4-41a4-ab28-e4ab58fc74a8',0,10,0,NULL,NULL),
('058fb7b8-ede9-49c9-bea1-ae5378ea0738',NULL,NULL,'568d1ac1-290e-4cea-9264-ed53ab1734d7','34f5b66f-1718-44f9-a98f-1980344ff4f4',2,20,1,'e1c8c55d-a9ef-4368-8fed-fe3e523e6adc',NULL),
('096a8975-e405-4bea-955b-552e637f39f8',NULL,'client-jwt','568d1ac1-290e-4cea-9264-ed53ab1734d7','253e4a6c-d982-44b9-bf7c-3bf3cca3a593',2,20,0,NULL,NULL),
('0f6d1417-eaa4-4c82-8030-6511c24f9f85',NULL,'auth-otp-form','568d1ac1-290e-4cea-9264-ed53ab1734d7','4558cdbe-e9b9-4a39-971f-b7bca35c2cb7',0,20,0,NULL,NULL),
('12b697e9-40b5-4f26-abda-1b4272340485',NULL,NULL,'568d1ac1-290e-4cea-9264-ed53ab1734d7','5dc21375-4c9b-4c9d-a5cb-4ee53ea8e72d',1,30,1,'0f3f6c38-6348-4bcb-a43c-d66c3199ad4a',NULL),
('1453fc61-aa42-4879-ade0-a9f1742050ac',NULL,'auth-spnego','568d1ac1-290e-4cea-9264-ed53ab1734d7','a541c8c7-1de8-4a7b-bf49-eb8d0dc7e445',3,20,0,NULL,NULL),
('1b66619d-d853-46a8-9c01-a42bd3cc4e17',NULL,NULL,'568d1ac1-290e-4cea-9264-ed53ab1734d7','4b0f8da0-7fca-40aa-97e2-2934364aa605',1,20,1,'4558cdbe-e9b9-4a39-971f-b7bca35c2cb7',NULL),
('1ea97b85-b1ee-40f6-a97c-4c6717a2c9d2',NULL,'reset-credentials-choose-user','568d1ac1-290e-4cea-9264-ed53ab1734d7','e9cb3cca-e50b-42e2-be9f-f57a1600658d',0,10,0,NULL,NULL),
('310375bb-d180-49e8-a030-823c14409c13',NULL,'auth-username-password-form','568d1ac1-290e-4cea-9264-ed53ab1734d7','4b0f8da0-7fca-40aa-97e2-2934364aa605',0,10,0,NULL,NULL),
('3112ffbe-7ee7-4eec-abb5-d32c69030c73',NULL,'client-secret','568d1ac1-290e-4cea-9264-ed53ab1734d7','253e4a6c-d982-44b9-bf7c-3bf3cca3a593',2,10,0,NULL,NULL),
('36f538ee-9a1f-43eb-9cb4-d9d31475e708',NULL,'client-x509','568d1ac1-290e-4cea-9264-ed53ab1734d7','253e4a6c-d982-44b9-bf7c-3bf3cca3a593',2,40,0,NULL,NULL),
('3b02f335-b3c4-4219-8ba1-ad5b22f39452',NULL,'identity-provider-redirector','568d1ac1-290e-4cea-9264-ed53ab1734d7','a541c8c7-1de8-4a7b-bf49-eb8d0dc7e445',2,25,0,NULL,NULL),
('3bc05223-02ec-4f1c-8208-470a3b0bf9ee',NULL,'direct-grant-validate-password','568d1ac1-290e-4cea-9264-ed53ab1734d7','5dc21375-4c9b-4c9d-a5cb-4ee53ea8e72d',0,20,0,NULL,NULL),
('3c9260c4-3337-4ac7-b4a8-f1aa14be5267',NULL,'http-basic-authenticator','568d1ac1-290e-4cea-9264-ed53ab1734d7','4a1e56dd-c469-428d-a818-9fd8e09d6ab5',0,10,0,NULL,NULL),
('41a23bf1-ead5-4eb5-bd59-04fc30b76588',NULL,'conditional-user-configured','568d1ac1-290e-4cea-9264-ed53ab1734d7','4558cdbe-e9b9-4a39-971f-b7bca35c2cb7',0,10,0,NULL,NULL),
('44b94d42-1e31-4864-bf22-17414e037b7b',NULL,NULL,'568d1ac1-290e-4cea-9264-ed53ab1734d7','a541c8c7-1de8-4a7b-bf49-eb8d0dc7e445',2,30,1,'4b0f8da0-7fca-40aa-97e2-2934364aa605',NULL),
('585aad80-d67e-4727-ac10-16604fe4d026',NULL,NULL,'568d1ac1-290e-4cea-9264-ed53ab1734d7','2fc2cd05-3774-4f2b-bfb8-4e6ae2b8e777',0,20,1,'34f5b66f-1718-44f9-a98f-1980344ff4f4',NULL),
('59de0f39-71c9-4c71-9913-195d5d2b6504',NULL,'idp-create-user-if-unique','568d1ac1-290e-4cea-9264-ed53ab1734d7','34f5b66f-1718-44f9-a98f-1980344ff4f4',2,10,0,NULL,'860b7ca4-8a23-41f3-b02f-63fda7faefd4'),
('67734bc4-c0c6-4798-8b63-c982dec649c3',NULL,'registration-page-form','568d1ac1-290e-4cea-9264-ed53ab1734d7','c8c994ae-0704-4387-9174-eaf87a12d6ae',0,10,1,'6630e050-5d43-438f-9a13-9268f303d81f',NULL),
('68352417-a542-4fa2-886a-0a3893808caa',NULL,'registration-recaptcha-action','568d1ac1-290e-4cea-9264-ed53ab1734d7','6630e050-5d43-438f-9a13-9268f303d81f',3,60,0,NULL,NULL),
('7214678d-f172-4a7f-8e7f-1baf55c68344',NULL,'registration-password-action','568d1ac1-290e-4cea-9264-ed53ab1734d7','6630e050-5d43-438f-9a13-9268f303d81f',0,50,0,NULL,NULL),
('72696e06-050e-4d3d-957a-f9f1eb3873cf',NULL,'idp-email-verification','568d1ac1-290e-4cea-9264-ed53ab1734d7','7b5f6e3e-950e-4fba-a790-66af89e3c3e9',2,10,0,NULL,NULL),
('74f19e1f-e833-4de8-88a7-a6d2a524fcb7',NULL,NULL,'568d1ac1-290e-4cea-9264-ed53ab1734d7','e9cb3cca-e50b-42e2-be9f-f57a1600658d',1,40,1,'8cb21356-f205-49fd-9378-55c43fd4793d',NULL),
('85c36a9f-0ff5-4f19-87f1-c39d9da404b7',NULL,NULL,'568d1ac1-290e-4cea-9264-ed53ab1734d7','57a181be-ffcb-4e1d-b170-fa7e55d3d5ce',1,20,1,'73c91286-3a85-496b-b23c-fbc5a857bd67',NULL),
('876fdbfc-83a7-41ca-972c-b736a64a82a2',NULL,'direct-grant-validate-username','568d1ac1-290e-4cea-9264-ed53ab1734d7','5dc21375-4c9b-4c9d-a5cb-4ee53ea8e72d',0,10,0,NULL,NULL),
('882b3076-a680-46a6-8df8-9e85c6686043',NULL,'auth-otp-form','568d1ac1-290e-4cea-9264-ed53ab1734d7','73c91286-3a85-496b-b23c-fbc5a857bd67',0,20,0,NULL,NULL),
('93501431-7669-4f8a-9bdd-c83a9bd3eb35',NULL,'idp-username-password-form','568d1ac1-290e-4cea-9264-ed53ab1734d7','57a181be-ffcb-4e1d-b170-fa7e55d3d5ce',0,10,0,NULL,NULL),
('93e8daef-f6e7-4c19-b4f5-1ae3788e543b',NULL,'auth-cookie','568d1ac1-290e-4cea-9264-ed53ab1734d7','a541c8c7-1de8-4a7b-bf49-eb8d0dc7e445',2,10,0,NULL,NULL),
('9a64f5a2-9cbc-4e23-b770-21fe77b7c4e9',NULL,'reset-credential-email','568d1ac1-290e-4cea-9264-ed53ab1734d7','e9cb3cca-e50b-42e2-be9f-f57a1600658d',0,20,0,NULL,NULL),
('a677ebb7-29e8-450d-a2da-2c6f5c6e48c0',NULL,'idp-review-profile','568d1ac1-290e-4cea-9264-ed53ab1734d7','2fc2cd05-3774-4f2b-bfb8-4e6ae2b8e777',0,10,0,NULL,'3c5301d9-e307-413c-9fa5-bb29953d6863'),
('a7b07b5f-5d9c-45de-99c1-6a3092c0d13e',NULL,'idp-confirm-link','568d1ac1-290e-4cea-9264-ed53ab1734d7','e1c8c55d-a9ef-4368-8fed-fe3e523e6adc',0,10,0,NULL,NULL),
('b08f8a16-13d9-4b86-b255-4010b21f007c',NULL,NULL,'568d1ac1-290e-4cea-9264-ed53ab1734d7','e1c8c55d-a9ef-4368-8fed-fe3e523e6adc',0,20,1,'7b5f6e3e-950e-4fba-a790-66af89e3c3e9',NULL),
('b591e582-1ee7-423e-82d6-d7025ccd137a',NULL,NULL,'568d1ac1-290e-4cea-9264-ed53ab1734d7','7b5f6e3e-950e-4fba-a790-66af89e3c3e9',2,20,1,'57a181be-ffcb-4e1d-b170-fa7e55d3d5ce',NULL),
('b89a34c1-ea89-4328-aed5-d90aeadc75ee',NULL,'conditional-user-configured','568d1ac1-290e-4cea-9264-ed53ab1734d7','73c91286-3a85-496b-b23c-fbc5a857bd67',0,10,0,NULL,NULL),
('bde8ba4e-13aa-4030-9eb0-e4450b22566e',NULL,'conditional-user-configured','568d1ac1-290e-4cea-9264-ed53ab1734d7','8cb21356-f205-49fd-9378-55c43fd4793d',0,10,0,NULL,NULL),
('c133f841-a85b-4c95-83fd-2bd0a9de8e14',NULL,'conditional-user-configured','568d1ac1-290e-4cea-9264-ed53ab1734d7','0f3f6c38-6348-4bcb-a43c-d66c3199ad4a',0,10,0,NULL,NULL),
('c9c8ce13-6491-427e-b84e-ec3cc10bd1b8',NULL,'registration-user-creation','568d1ac1-290e-4cea-9264-ed53ab1734d7','6630e050-5d43-438f-9a13-9268f303d81f',0,20,0,NULL,NULL),
('d639d830-c9bc-402c-b4f5-f189eeee8c5b',NULL,'direct-grant-validate-otp','568d1ac1-290e-4cea-9264-ed53ab1734d7','0f3f6c38-6348-4bcb-a43c-d66c3199ad4a',0,20,0,NULL,NULL),
('db37cdef-a811-4755-8244-4f996be132c4',NULL,'reset-password','568d1ac1-290e-4cea-9264-ed53ab1734d7','e9cb3cca-e50b-42e2-be9f-f57a1600658d',0,30,0,NULL,NULL),
('e02375c3-e571-4cae-a10b-085fc6c16c40',NULL,'registration-terms-and-conditions','568d1ac1-290e-4cea-9264-ed53ab1734d7','6630e050-5d43-438f-9a13-9268f303d81f',3,70,0,NULL,NULL),
('e6a38550-1009-4c09-9eb7-9c499d4719cf',NULL,'reset-otp','568d1ac1-290e-4cea-9264-ed53ab1734d7','8cb21356-f205-49fd-9378-55c43fd4793d',0,20,0,NULL,NULL),
('f5c0a237-778f-4657-8d51-259fec67026f',NULL,'client-secret-jwt','568d1ac1-290e-4cea-9264-ed53ab1734d7','253e4a6c-d982-44b9-bf7c-3bf3cca3a593',2,30,0,NULL,NULL);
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
('0f3f6c38-6348-4bcb-a43c-d66c3199ad4a','Direct Grant - Conditional OTP','Flow to determine if the OTP is required for the authentication','568d1ac1-290e-4cea-9264-ed53ab1734d7','basic-flow',0,1),
('253e4a6c-d982-44b9-bf7c-3bf3cca3a593','clients','Base authentication for clients','568d1ac1-290e-4cea-9264-ed53ab1734d7','client-flow',1,1),
('2f4289f5-50f4-41a4-ab28-e4ab58fc74a8','docker auth','Used by Docker clients to authenticate against the IDP','568d1ac1-290e-4cea-9264-ed53ab1734d7','basic-flow',1,1),
('2fc2cd05-3774-4f2b-bfb8-4e6ae2b8e777','first broker login','Actions taken after first broker login with identity provider account, which is not yet linked to any Keycloak account','568d1ac1-290e-4cea-9264-ed53ab1734d7','basic-flow',1,1),
('34f5b66f-1718-44f9-a98f-1980344ff4f4','User creation or linking','Flow for the existing/non-existing user alternatives','568d1ac1-290e-4cea-9264-ed53ab1734d7','basic-flow',0,1),
('4558cdbe-e9b9-4a39-971f-b7bca35c2cb7','Browser - Conditional OTP','Flow to determine if the OTP is required for the authentication','568d1ac1-290e-4cea-9264-ed53ab1734d7','basic-flow',0,1),
('4a1e56dd-c469-428d-a818-9fd8e09d6ab5','saml ecp','SAML ECP Profile Authentication Flow','568d1ac1-290e-4cea-9264-ed53ab1734d7','basic-flow',1,1),
('4b0f8da0-7fca-40aa-97e2-2934364aa605','forms','Username, password, otp and other auth forms.','568d1ac1-290e-4cea-9264-ed53ab1734d7','basic-flow',0,1),
('57a181be-ffcb-4e1d-b170-fa7e55d3d5ce','Verify Existing Account by Re-authentication','Reauthentication of existing account','568d1ac1-290e-4cea-9264-ed53ab1734d7','basic-flow',0,1),
('5dc21375-4c9b-4c9d-a5cb-4ee53ea8e72d','direct grant','OpenID Connect Resource Owner Grant','568d1ac1-290e-4cea-9264-ed53ab1734d7','basic-flow',1,1),
('6630e050-5d43-438f-9a13-9268f303d81f','registration form','Registration form','568d1ac1-290e-4cea-9264-ed53ab1734d7','form-flow',0,1),
('73c91286-3a85-496b-b23c-fbc5a857bd67','First broker login - Conditional OTP','Flow to determine if the OTP is required for the authentication','568d1ac1-290e-4cea-9264-ed53ab1734d7','basic-flow',0,1),
('7b5f6e3e-950e-4fba-a790-66af89e3c3e9','Account verification options','Method with which to verity the existing account','568d1ac1-290e-4cea-9264-ed53ab1734d7','basic-flow',0,1),
('8cb21356-f205-49fd-9378-55c43fd4793d','Reset - Conditional OTP','Flow to determine if the OTP should be reset or not. Set to REQUIRED to force.','568d1ac1-290e-4cea-9264-ed53ab1734d7','basic-flow',0,1),
('a541c8c7-1de8-4a7b-bf49-eb8d0dc7e445','browser','Browser based authentication','568d1ac1-290e-4cea-9264-ed53ab1734d7','basic-flow',1,1),
('c8c994ae-0704-4387-9174-eaf87a12d6ae','registration','Registration flow','568d1ac1-290e-4cea-9264-ed53ab1734d7','basic-flow',1,1),
('e1c8c55d-a9ef-4368-8fed-fe3e523e6adc','Handle Existing Account','Handle what to do if there is existing account with same email/username like authenticated identity provider','568d1ac1-290e-4cea-9264-ed53ab1734d7','basic-flow',0,1),
('e9cb3cca-e50b-42e2-be9f-f57a1600658d','reset credentials','Reset credentials for a user if they forgot their password or something','568d1ac1-290e-4cea-9264-ed53ab1734d7','basic-flow',1,1);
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
('3c5301d9-e307-413c-9fa5-bb29953d6863','review profile config','568d1ac1-290e-4cea-9264-ed53ab1734d7'),
('860b7ca4-8a23-41f3-b02f-63fda7faefd4','create unique user config','568d1ac1-290e-4cea-9264-ed53ab1734d7');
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
('3c5301d9-e307-413c-9fa5-bb29953d6863','missing','update.profile.on.first.login'),
('860b7ca4-8a23-41f3-b02f-63fda7faefd4','false','require.password.update.after.registration');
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
('2ed44ea9-6804-4191-8ab4-9c294dac4113',1,0,'account',0,1,NULL,'/realms/master/account/',0,NULL,0,'568d1ac1-290e-4cea-9264-ed53ab1734d7','openid-connect',0,0,0,'${client_account}',0,'client-secret','${authBaseUrl}',NULL,NULL,1,0,0,0),
('76fc8cf6-327f-4942-8560-6573b51243fa',1,0,'broker',0,0,NULL,NULL,1,NULL,0,'568d1ac1-290e-4cea-9264-ed53ab1734d7','openid-connect',0,0,0,'${client_broker}',0,'client-secret',NULL,NULL,NULL,1,0,0,0),
('9e75bc14-851b-49a8-b89f-003bc48b5ce6',1,0,'master-realm',0,0,NULL,NULL,1,NULL,0,'568d1ac1-290e-4cea-9264-ed53ab1734d7',NULL,0,0,0,'master Realm',0,'client-secret',NULL,NULL,NULL,1,0,0,0),
('a69dc428-8545-407b-9358-b08f08a84bcf',1,1,'admin-cli',0,1,NULL,NULL,0,NULL,0,'568d1ac1-290e-4cea-9264-ed53ab1734d7','openid-connect',0,0,0,'${client_admin-cli}',0,'client-secret',NULL,NULL,NULL,0,0,1,0),
('afdafa1f-4771-45c8-8a1d-06fdae1b0fae',1,1,'security-admin-console',0,1,NULL,'/admin/master/console/',0,NULL,0,'568d1ac1-290e-4cea-9264-ed53ab1734d7','openid-connect',0,0,0,'${client_security-admin-console}',0,'client-secret','${authAdminUrl}',NULL,NULL,1,0,0,0),
('bd749850-4a59-4000-96af-1259069ce21a',1,0,'account-console',0,1,NULL,'/realms/master/account/',0,NULL,0,'568d1ac1-290e-4cea-9264-ed53ab1734d7','openid-connect',0,0,0,'${client_account-console}',0,'client-secret','${authBaseUrl}',NULL,NULL,1,0,0,0);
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
('2ed44ea9-6804-4191-8ab4-9c294dac4113','post.logout.redirect.uris','+'),
('a69dc428-8545-407b-9358-b08f08a84bcf','client.use.lightweight.access.token.enabled','true'),
('afdafa1f-4771-45c8-8a1d-06fdae1b0fae','client.use.lightweight.access.token.enabled','true'),
('afdafa1f-4771-45c8-8a1d-06fdae1b0fae','pkce.code.challenge.method','S256'),
('afdafa1f-4771-45c8-8a1d-06fdae1b0fae','post.logout.redirect.uris','+'),
('bd749850-4a59-4000-96af-1259069ce21a','pkce.code.challenge.method','S256'),
('bd749850-4a59-4000-96af-1259069ce21a','post.logout.redirect.uris','+');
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
('088cfad7-8b42-4603-abd4-05f9431df0b3','basic','568d1ac1-290e-4cea-9264-ed53ab1734d7','OpenID Connect scope for add all basic claims to the token','openid-connect'),
('2425771f-24fb-4888-8c9b-41374f2fc7e2','roles','568d1ac1-290e-4cea-9264-ed53ab1734d7','OpenID Connect scope for add user roles to the access token','openid-connect'),
('36673e8c-218a-4183-a472-91f51b91e0b5','address','568d1ac1-290e-4cea-9264-ed53ab1734d7','OpenID Connect built-in scope: address','openid-connect'),
('4378646a-65b6-4d6e-9610-275846d59c94','profile','568d1ac1-290e-4cea-9264-ed53ab1734d7','OpenID Connect built-in scope: profile','openid-connect'),
('4d31ab37-2796-47af-a0d6-e199a749df82','offline_access','568d1ac1-290e-4cea-9264-ed53ab1734d7','OpenID Connect built-in scope: offline_access','openid-connect'),
('4dae732c-5a49-472b-833d-6e3cc74621da','acr','568d1ac1-290e-4cea-9264-ed53ab1734d7','OpenID Connect scope for add acr (authentication context class reference) to the token','openid-connect'),
('5f563e51-0520-4148-9d7f-b3c13b7663d7','saml_organization','568d1ac1-290e-4cea-9264-ed53ab1734d7','Organization Membership','saml'),
('6b14e04c-be51-4921-9265-9ced9c8b99bb','role_list','568d1ac1-290e-4cea-9264-ed53ab1734d7','SAML role list','saml'),
('8aef20ae-a9bb-42be-b622-bf20cf5e685a','web-origins','568d1ac1-290e-4cea-9264-ed53ab1734d7','OpenID Connect scope for add allowed web origins to the access token','openid-connect'),
('b737b756-c2a2-4a29-b4dc-3d38119fdb4d','organization','568d1ac1-290e-4cea-9264-ed53ab1734d7','Additional claims about the organization a subject belongs to','openid-connect'),
('c441922f-2fe7-4d5f-a80f-9cb4b83e41ef','phone','568d1ac1-290e-4cea-9264-ed53ab1734d7','OpenID Connect built-in scope: phone','openid-connect'),
('ccab2ea9-ca9d-49bd-bb6e-216f15188b6b','email','568d1ac1-290e-4cea-9264-ed53ab1734d7','OpenID Connect built-in scope: email','openid-connect'),
('cfdfa390-bc3b-4223-af6c-10a31ba06d31','microprofile-jwt','568d1ac1-290e-4cea-9264-ed53ab1734d7','Microprofile - JWT built-in scope','openid-connect');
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
('088cfad7-8b42-4603-abd4-05f9431df0b3','false','display.on.consent.screen'),
('088cfad7-8b42-4603-abd4-05f9431df0b3','false','include.in.token.scope'),
('2425771f-24fb-4888-8c9b-41374f2fc7e2','${rolesScopeConsentText}','consent.screen.text'),
('2425771f-24fb-4888-8c9b-41374f2fc7e2','true','display.on.consent.screen'),
('2425771f-24fb-4888-8c9b-41374f2fc7e2','false','include.in.token.scope'),
('36673e8c-218a-4183-a472-91f51b91e0b5','${addressScopeConsentText}','consent.screen.text'),
('36673e8c-218a-4183-a472-91f51b91e0b5','true','display.on.consent.screen'),
('36673e8c-218a-4183-a472-91f51b91e0b5','true','include.in.token.scope'),
('4378646a-65b6-4d6e-9610-275846d59c94','${profileScopeConsentText}','consent.screen.text'),
('4378646a-65b6-4d6e-9610-275846d59c94','true','display.on.consent.screen'),
('4378646a-65b6-4d6e-9610-275846d59c94','true','include.in.token.scope'),
('4d31ab37-2796-47af-a0d6-e199a749df82','${offlineAccessScopeConsentText}','consent.screen.text'),
('4d31ab37-2796-47af-a0d6-e199a749df82','true','display.on.consent.screen'),
('4dae732c-5a49-472b-833d-6e3cc74621da','false','display.on.consent.screen'),
('4dae732c-5a49-472b-833d-6e3cc74621da','false','include.in.token.scope'),
('5f563e51-0520-4148-9d7f-b3c13b7663d7','false','display.on.consent.screen'),
('6b14e04c-be51-4921-9265-9ced9c8b99bb','${samlRoleListScopeConsentText}','consent.screen.text'),
('6b14e04c-be51-4921-9265-9ced9c8b99bb','true','display.on.consent.screen'),
('8aef20ae-a9bb-42be-b622-bf20cf5e685a','','consent.screen.text'),
('8aef20ae-a9bb-42be-b622-bf20cf5e685a','false','display.on.consent.screen'),
('8aef20ae-a9bb-42be-b622-bf20cf5e685a','false','include.in.token.scope'),
('b737b756-c2a2-4a29-b4dc-3d38119fdb4d','${organizationScopeConsentText}','consent.screen.text'),
('b737b756-c2a2-4a29-b4dc-3d38119fdb4d','true','display.on.consent.screen'),
('b737b756-c2a2-4a29-b4dc-3d38119fdb4d','true','include.in.token.scope'),
('c441922f-2fe7-4d5f-a80f-9cb4b83e41ef','${phoneScopeConsentText}','consent.screen.text'),
('c441922f-2fe7-4d5f-a80f-9cb4b83e41ef','true','display.on.consent.screen'),
('c441922f-2fe7-4d5f-a80f-9cb4b83e41ef','true','include.in.token.scope'),
('ccab2ea9-ca9d-49bd-bb6e-216f15188b6b','${emailScopeConsentText}','consent.screen.text'),
('ccab2ea9-ca9d-49bd-bb6e-216f15188b6b','true','display.on.consent.screen'),
('ccab2ea9-ca9d-49bd-bb6e-216f15188b6b','true','include.in.token.scope'),
('cfdfa390-bc3b-4223-af6c-10a31ba06d31','false','display.on.consent.screen'),
('cfdfa390-bc3b-4223-af6c-10a31ba06d31','true','include.in.token.scope');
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
('2ed44ea9-6804-4191-8ab4-9c294dac4113','088cfad7-8b42-4603-abd4-05f9431df0b3',1),
('2ed44ea9-6804-4191-8ab4-9c294dac4113','2425771f-24fb-4888-8c9b-41374f2fc7e2',1),
('2ed44ea9-6804-4191-8ab4-9c294dac4113','36673e8c-218a-4183-a472-91f51b91e0b5',0),
('2ed44ea9-6804-4191-8ab4-9c294dac4113','4378646a-65b6-4d6e-9610-275846d59c94',1),
('2ed44ea9-6804-4191-8ab4-9c294dac4113','4d31ab37-2796-47af-a0d6-e199a749df82',0),
('2ed44ea9-6804-4191-8ab4-9c294dac4113','4dae732c-5a49-472b-833d-6e3cc74621da',1),
('2ed44ea9-6804-4191-8ab4-9c294dac4113','8aef20ae-a9bb-42be-b622-bf20cf5e685a',1),
('2ed44ea9-6804-4191-8ab4-9c294dac4113','b737b756-c2a2-4a29-b4dc-3d38119fdb4d',0),
('2ed44ea9-6804-4191-8ab4-9c294dac4113','c441922f-2fe7-4d5f-a80f-9cb4b83e41ef',0),
('2ed44ea9-6804-4191-8ab4-9c294dac4113','ccab2ea9-ca9d-49bd-bb6e-216f15188b6b',1),
('2ed44ea9-6804-4191-8ab4-9c294dac4113','cfdfa390-bc3b-4223-af6c-10a31ba06d31',0),
('76fc8cf6-327f-4942-8560-6573b51243fa','088cfad7-8b42-4603-abd4-05f9431df0b3',1),
('76fc8cf6-327f-4942-8560-6573b51243fa','2425771f-24fb-4888-8c9b-41374f2fc7e2',1),
('76fc8cf6-327f-4942-8560-6573b51243fa','36673e8c-218a-4183-a472-91f51b91e0b5',0),
('76fc8cf6-327f-4942-8560-6573b51243fa','4378646a-65b6-4d6e-9610-275846d59c94',1),
('76fc8cf6-327f-4942-8560-6573b51243fa','4d31ab37-2796-47af-a0d6-e199a749df82',0),
('76fc8cf6-327f-4942-8560-6573b51243fa','4dae732c-5a49-472b-833d-6e3cc74621da',1),
('76fc8cf6-327f-4942-8560-6573b51243fa','8aef20ae-a9bb-42be-b622-bf20cf5e685a',1),
('76fc8cf6-327f-4942-8560-6573b51243fa','b737b756-c2a2-4a29-b4dc-3d38119fdb4d',0),
('76fc8cf6-327f-4942-8560-6573b51243fa','c441922f-2fe7-4d5f-a80f-9cb4b83e41ef',0),
('76fc8cf6-327f-4942-8560-6573b51243fa','ccab2ea9-ca9d-49bd-bb6e-216f15188b6b',1),
('76fc8cf6-327f-4942-8560-6573b51243fa','cfdfa390-bc3b-4223-af6c-10a31ba06d31',0),
('9e75bc14-851b-49a8-b89f-003bc48b5ce6','088cfad7-8b42-4603-abd4-05f9431df0b3',1),
('9e75bc14-851b-49a8-b89f-003bc48b5ce6','2425771f-24fb-4888-8c9b-41374f2fc7e2',1),
('9e75bc14-851b-49a8-b89f-003bc48b5ce6','36673e8c-218a-4183-a472-91f51b91e0b5',0),
('9e75bc14-851b-49a8-b89f-003bc48b5ce6','4378646a-65b6-4d6e-9610-275846d59c94',1),
('9e75bc14-851b-49a8-b89f-003bc48b5ce6','4d31ab37-2796-47af-a0d6-e199a749df82',0),
('9e75bc14-851b-49a8-b89f-003bc48b5ce6','4dae732c-5a49-472b-833d-6e3cc74621da',1),
('9e75bc14-851b-49a8-b89f-003bc48b5ce6','8aef20ae-a9bb-42be-b622-bf20cf5e685a',1),
('9e75bc14-851b-49a8-b89f-003bc48b5ce6','b737b756-c2a2-4a29-b4dc-3d38119fdb4d',0),
('9e75bc14-851b-49a8-b89f-003bc48b5ce6','c441922f-2fe7-4d5f-a80f-9cb4b83e41ef',0),
('9e75bc14-851b-49a8-b89f-003bc48b5ce6','ccab2ea9-ca9d-49bd-bb6e-216f15188b6b',1),
('9e75bc14-851b-49a8-b89f-003bc48b5ce6','cfdfa390-bc3b-4223-af6c-10a31ba06d31',0),
('a69dc428-8545-407b-9358-b08f08a84bcf','088cfad7-8b42-4603-abd4-05f9431df0b3',1),
('a69dc428-8545-407b-9358-b08f08a84bcf','2425771f-24fb-4888-8c9b-41374f2fc7e2',1),
('a69dc428-8545-407b-9358-b08f08a84bcf','36673e8c-218a-4183-a472-91f51b91e0b5',0),
('a69dc428-8545-407b-9358-b08f08a84bcf','4378646a-65b6-4d6e-9610-275846d59c94',1),
('a69dc428-8545-407b-9358-b08f08a84bcf','4d31ab37-2796-47af-a0d6-e199a749df82',0),
('a69dc428-8545-407b-9358-b08f08a84bcf','4dae732c-5a49-472b-833d-6e3cc74621da',1),
('a69dc428-8545-407b-9358-b08f08a84bcf','8aef20ae-a9bb-42be-b622-bf20cf5e685a',1),
('a69dc428-8545-407b-9358-b08f08a84bcf','b737b756-c2a2-4a29-b4dc-3d38119fdb4d',0),
('a69dc428-8545-407b-9358-b08f08a84bcf','c441922f-2fe7-4d5f-a80f-9cb4b83e41ef',0),
('a69dc428-8545-407b-9358-b08f08a84bcf','ccab2ea9-ca9d-49bd-bb6e-216f15188b6b',1),
('a69dc428-8545-407b-9358-b08f08a84bcf','cfdfa390-bc3b-4223-af6c-10a31ba06d31',0),
('afdafa1f-4771-45c8-8a1d-06fdae1b0fae','088cfad7-8b42-4603-abd4-05f9431df0b3',1),
('afdafa1f-4771-45c8-8a1d-06fdae1b0fae','2425771f-24fb-4888-8c9b-41374f2fc7e2',1),
('afdafa1f-4771-45c8-8a1d-06fdae1b0fae','36673e8c-218a-4183-a472-91f51b91e0b5',0),
('afdafa1f-4771-45c8-8a1d-06fdae1b0fae','4378646a-65b6-4d6e-9610-275846d59c94',1),
('afdafa1f-4771-45c8-8a1d-06fdae1b0fae','4d31ab37-2796-47af-a0d6-e199a749df82',0),
('afdafa1f-4771-45c8-8a1d-06fdae1b0fae','4dae732c-5a49-472b-833d-6e3cc74621da',1),
('afdafa1f-4771-45c8-8a1d-06fdae1b0fae','8aef20ae-a9bb-42be-b622-bf20cf5e685a',1),
('afdafa1f-4771-45c8-8a1d-06fdae1b0fae','b737b756-c2a2-4a29-b4dc-3d38119fdb4d',0),
('afdafa1f-4771-45c8-8a1d-06fdae1b0fae','c441922f-2fe7-4d5f-a80f-9cb4b83e41ef',0),
('afdafa1f-4771-45c8-8a1d-06fdae1b0fae','ccab2ea9-ca9d-49bd-bb6e-216f15188b6b',1),
('afdafa1f-4771-45c8-8a1d-06fdae1b0fae','cfdfa390-bc3b-4223-af6c-10a31ba06d31',0),
('bd749850-4a59-4000-96af-1259069ce21a','088cfad7-8b42-4603-abd4-05f9431df0b3',1),
('bd749850-4a59-4000-96af-1259069ce21a','2425771f-24fb-4888-8c9b-41374f2fc7e2',1),
('bd749850-4a59-4000-96af-1259069ce21a','36673e8c-218a-4183-a472-91f51b91e0b5',0),
('bd749850-4a59-4000-96af-1259069ce21a','4378646a-65b6-4d6e-9610-275846d59c94',1),
('bd749850-4a59-4000-96af-1259069ce21a','4d31ab37-2796-47af-a0d6-e199a749df82',0),
('bd749850-4a59-4000-96af-1259069ce21a','4dae732c-5a49-472b-833d-6e3cc74621da',1),
('bd749850-4a59-4000-96af-1259069ce21a','8aef20ae-a9bb-42be-b622-bf20cf5e685a',1),
('bd749850-4a59-4000-96af-1259069ce21a','b737b756-c2a2-4a29-b4dc-3d38119fdb4d',0),
('bd749850-4a59-4000-96af-1259069ce21a','c441922f-2fe7-4d5f-a80f-9cb4b83e41ef',0),
('bd749850-4a59-4000-96af-1259069ce21a','ccab2ea9-ca9d-49bd-bb6e-216f15188b6b',1),
('bd749850-4a59-4000-96af-1259069ce21a','cfdfa390-bc3b-4223-af6c-10a31ba06d31',0);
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
('4d31ab37-2796-47af-a0d6-e199a749df82','6332e793-c90a-4fcb-98d2-eb60ad823f96');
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
('26ca832b-7af2-4245-baf4-f6a58b1a5728','Full Scope Disabled','568d1ac1-290e-4cea-9264-ed53ab1734d7','scope','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','568d1ac1-290e-4cea-9264-ed53ab1734d7','anonymous'),
('37040a72-b3dd-4110-be19-0daf4a1e3a98','Allowed Protocol Mapper Types','568d1ac1-290e-4cea-9264-ed53ab1734d7','allowed-protocol-mappers','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','568d1ac1-290e-4cea-9264-ed53ab1734d7','anonymous'),
('38abcc7a-23d8-4352-93b9-a343453274dd','Allowed Client Scopes','568d1ac1-290e-4cea-9264-ed53ab1734d7','allowed-client-templates','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','568d1ac1-290e-4cea-9264-ed53ab1734d7','anonymous'),
('523e60a9-8fb5-4dee-ad35-facfff5db108','Allowed Client Scopes','568d1ac1-290e-4cea-9264-ed53ab1734d7','allowed-client-templates','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','568d1ac1-290e-4cea-9264-ed53ab1734d7','authenticated'),
('9d52bf0e-4d90-423c-a537-259b8adda440',NULL,'568d1ac1-290e-4cea-9264-ed53ab1734d7','declarative-user-profile','org.keycloak.userprofile.UserProfileProvider','568d1ac1-290e-4cea-9264-ed53ab1734d7',NULL),
('b3515541-61d7-411f-afe3-0c7a597a5535','Trusted Hosts','568d1ac1-290e-4cea-9264-ed53ab1734d7','trusted-hosts','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','568d1ac1-290e-4cea-9264-ed53ab1734d7','anonymous'),
('bacb6998-62e6-4c4b-bc2b-d232f8135a42','rsa-enc-generated','568d1ac1-290e-4cea-9264-ed53ab1734d7','rsa-enc-generated','org.keycloak.keys.KeyProvider','568d1ac1-290e-4cea-9264-ed53ab1734d7',NULL),
('bccd1b49-8a7e-4e10-8f8b-68c8f7c53039','Max Clients Limit','568d1ac1-290e-4cea-9264-ed53ab1734d7','max-clients','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','568d1ac1-290e-4cea-9264-ed53ab1734d7','anonymous'),
('cc81e575-7cd0-4395-8c62-35406e41acbe','hmac-generated-hs512','568d1ac1-290e-4cea-9264-ed53ab1734d7','hmac-generated','org.keycloak.keys.KeyProvider','568d1ac1-290e-4cea-9264-ed53ab1734d7',NULL),
('dd4ed7eb-cce9-49fb-9b91-7134e70f6ca9','Consent Required','568d1ac1-290e-4cea-9264-ed53ab1734d7','consent-required','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','568d1ac1-290e-4cea-9264-ed53ab1734d7','anonymous'),
('e3bdc0dc-c1d8-464e-a103-e3f0d6aff4a2','rsa-generated','568d1ac1-290e-4cea-9264-ed53ab1734d7','rsa-generated','org.keycloak.keys.KeyProvider','568d1ac1-290e-4cea-9264-ed53ab1734d7',NULL),
('f10aafe4-ff67-45c1-a875-c64d75078587','Allowed Protocol Mapper Types','568d1ac1-290e-4cea-9264-ed53ab1734d7','allowed-protocol-mappers','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','568d1ac1-290e-4cea-9264-ed53ab1734d7','authenticated'),
('fda2ca36-5ba4-49f0-9ade-8cae713c3d2f','aes-generated','568d1ac1-290e-4cea-9264-ed53ab1734d7','aes-generated','org.keycloak.keys.KeyProvider','568d1ac1-290e-4cea-9264-ed53ab1734d7',NULL);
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
('01b547f9-4751-4bff-8d68-80a98c23f0bf','bacb6998-62e6-4c4b-bc2b-d232f8135a42','priority','100'),
('0214a160-163b-40d1-b772-42d4d21e9e53','f10aafe4-ff67-45c1-a875-c64d75078587','allowed-protocol-mapper-types','oidc-sha256-pairwise-sub-mapper'),
('026237fb-755e-4a7e-b089-27a84b6741bb','bacb6998-62e6-4c4b-bc2b-d232f8135a42','privateKey','MIIEpAIBAAKCAQEAwu7LqGnwVoBZxm5Kj5rOjJjB7Ij0Sh3d9aohW3WgxdvJy7I2xKZd5G9ULhpu+d4o5M7IS+kmwDhbaQToadSCkBYV5+YLe4xoReeRf1w0cUWM9i6qz2Sd7FVsnn93g3hIszqd4us/ZYZpGSPSpAPLy+96MZsUu4TDsT9OeZcp5oRkCDBv6WzjMIelBl38GJPw8QbiMD7NufFTLRRYg53O53QUG3vE192pFjEwMWaUeUTvpqj9FAqO3LMlkaLksVM65ObTCm/eyw8l873QBZMWkgx8bpSzaTMjwEwyyX1lsjYr7XWdo2MyXOlRbK2h1gO7SWNzLe01o8riXyxuhP8FlwIDAQABAoIBABmEr+iA0H5NGHOKO1HdTtjHo+tWamnMIHhpKIC+lKi82F1FcTdWcsgqwsxeQtThqQd7Amwy6L2/zZz2kC5P1t+3OcWShJeh49dINJswSN/jM6GEA8cD7Es59kQxekXIWKFjNQlgXnuTQu2QQPeeVO7Xj27bAbXNRYj4jp9gPeiihVTf4oGz9aPUs17wDs7vEN/w+SWB08NoTh5RbpA6Q2+DDfQgeGCNIkkx58Av9Gb+evn0dEGghDRSfduBKpMWnoUe9EbQTdZLSZNPJS7wVXj5gq0ZKu78OC+48BZ4qbEHU9ROTM8ENpFchvK1NkvaWwgkpS7G5apx2nlsUe0hj0ECgYEA+ZM/XF+zVEetHs1/XO76w47Nm3+PeshbcO4BppViaelk6qFw8lnyJmI30jfkb8MT+Ii65Zc4Yz0sQ0gGIjQo1K4ozmmXMVt1uSPk921ZPSOHX0up+Koc9cZnP4x9KRTrsuYjI986Vy3vLF5n3nk4xdk9/gTjy1KuAkTIZGf+8pECgYEAx/Nxe5HOqgeZAF/gYT8bLqWLnp8riUsuMmpfg7XAbW8D/4wcte9nI5X9b9DRClhpCzxDfC6t1NNtHhC/h6iOT/tCOTY5RvhoeQxMr9Tz/lp6gGIUww6aeKfDaqb8sOWXMYZpxs+6AZbYKJ6W+ahn2LKyf2HtfhcKTtPyWhQkuacCgYBc6kwJiPuLog+6ywjiwXoMekrj3G6/aH5aodFtgmocQi83Bxm0sHXtgl2D3xkl3ru9qLHkLhNpJuomtlbKPx8AZ0J77mXCk2lVnx5sW4KAt4x7lwDVugeEHPRtfVFPjSFe/j0Q6teeg1Rq8U68TecsCYAB5TIljUeJQrBUaT9KcQKBgQCdfy52bSViXNWxq9OsBe89UPynFy1N2cArygouTu2hxX5avlynGkodh7m3Z74g7f7f8LofiQ03xMoAkqSrEKP4cCt7sTBwrJ5uKrgFEDKYuWAg3CEKe+hE/bA5xArqtA3h3sRW66zSL6VYaYL2aCZUVH2xRMuzNCbUbLJLLe63pQKBgQDr/xAOEXE9qZj2wrJvm7ky+d0IWcDjrTerdQkSMBpzv4dcj2lRA1kQWeH12mTRy156AfY5MBNAwj3r8zSIGHEllq9mQxqIA3hnEXGmVBQL4HsCuvpJEsD3OoG1thRWEs15kbweT6mmt71AZRwDMPrNeoTQi4w2N8nO51NP+6RYcw=='),
('0da77226-ace4-4640-a2a4-f715cdda1a82','37040a72-b3dd-4110-be19-0daf4a1e3a98','allowed-protocol-mapper-types','oidc-sha256-pairwise-sub-mapper'),
('22e87887-4f36-4d75-9d2a-86917265289c','e3bdc0dc-c1d8-464e-a103-e3f0d6aff4a2','keyUse','SIG'),
('2898969f-d330-4b86-84c2-7c5971ad2b9f','37040a72-b3dd-4110-be19-0daf4a1e3a98','allowed-protocol-mapper-types','saml-role-list-mapper'),
('2e1e3275-9bcf-4fdc-a539-9c8900aa751c','f10aafe4-ff67-45c1-a875-c64d75078587','allowed-protocol-mapper-types','saml-user-attribute-mapper'),
('32af1794-8925-4a17-bbd4-d43ec7d44398','bacb6998-62e6-4c4b-bc2b-d232f8135a42','certificate','MIICmzCCAYMCBgGh84GYDTANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTE5MTExMDE4WhcNMzYxMTE5MTExMTU4WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDC7suoafBWgFnGbkqPms6MmMHsiPRKHd31qiFbdaDF28nLsjbEpl3kb1QuGm753ijkzshL6SbAOFtpBOhp1IKQFhXn5gt7jGhF55F/XDRxRYz2LqrPZJ3sVWyef3eDeEizOp3i6z9lhmkZI9KkA8vL73oxmxS7hMOxP055lynmhGQIMG/pbOMwh6UGXfwYk/DxBuIwPs258VMtFFiDnc7ndBQbe8TX3akWMTAxZpR5RO+mqP0UCo7csyWRouSxUzrk5tMKb97LDyXzvdAFkxaSDHxulLNpMyPATDLJfWWyNivtdZ2jYzJc6VFsraHWA7tJY3Mt7TWjyuJfLG6E/wWXAgMBAAEwDQYJKoZIhvcNAQELBQADggEBALogddGwuWKxMM/ntY4+mVgvxg47/yxEjArD3UwfO9zpkaVEdwv1ZMe4GrkdwZWo4Jq0VkkqUe8IW2IIQ+NbwD6JX2T2NnDkLrUJg5JaZpmF+6U0uYW3VziGAMXXtLbVxA1OqLLcD5kRJE+mfRpfsE8m/ojhwsPV6fs1Tvud0/BVK5IK1jIi7y+HxNRJq2cdi/i0HAnQRbcrLKyoXvTKnTn81jxQB5mwU62LGVM7Ku5P4vyP9wgp8CwP+8eU7Oy7JeCIRwa8Fu1oH0YS9LvFasCAGls+9OrmIJbP8eug0wDOSq7tA8BFgUuxryKoq9+UvkdjBpLnUXf0Ihfp3/4PGQM='),
('3cabb2dd-08ba-4093-96fe-916e9320a2f5','38abcc7a-23d8-4352-93b9-a343453274dd','allow-default-scopes','true'),
('40c0965b-6396-42e8-832f-58c4ec20b518','37040a72-b3dd-4110-be19-0daf4a1e3a98','allowed-protocol-mapper-types','oidc-full-name-mapper'),
('41611a67-5359-4bac-8489-fcaac264302c','f10aafe4-ff67-45c1-a875-c64d75078587','allowed-protocol-mapper-types','oidc-usermodel-attribute-mapper'),
('433f723e-cdf9-4829-9cbd-c47115a90de2','bccd1b49-8a7e-4e10-8f8b-68c8f7c53039','max-clients','200'),
('463ae3d1-19f4-4221-b21e-76073a96e392','bacb6998-62e6-4c4b-bc2b-d232f8135a42','keyUse','ENC'),
('46d7a51a-f802-4020-96b2-9fd65d3ea540','cc81e575-7cd0-4395-8c62-35406e41acbe','kid','93249fbd-0e61-4aee-9490-32109a764e5b'),
('4a1ec125-24c5-4b46-ac97-84a800a1a565','37040a72-b3dd-4110-be19-0daf4a1e3a98','allowed-protocol-mapper-types','oidc-address-mapper'),
('4de536fc-35d0-4a59-a5eb-96d13574b624','37040a72-b3dd-4110-be19-0daf4a1e3a98','allowed-protocol-mapper-types','saml-user-attribute-mapper'),
('4e8328db-5dd4-4199-b752-1fca251326ad','e3bdc0dc-c1d8-464e-a103-e3f0d6aff4a2','priority','100'),
('589ddefa-fd89-43ff-a46f-7398d9755988','fda2ca36-5ba4-49f0-9ade-8cae713c3d2f','kid','9a98484d-628d-4569-96f5-155a9577e94b'),
('650abeb4-3d3a-4aad-99ad-7e2f27670e5d','f10aafe4-ff67-45c1-a875-c64d75078587','allowed-protocol-mapper-types','oidc-full-name-mapper'),
('6a08422e-fdbe-4592-bb8e-390363e7fee5','9d52bf0e-4d90-423c-a537-259b8adda440','kc.user.profile.config','{\"attributes\":[{\"name\":\"username\",\"displayName\":\"${username}\",\"validations\":{\"length\":{\"min\":3,\"max\":255},\"username-prohibited-characters\":{},\"up-username-not-idn-homograph\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"email\",\"displayName\":\"${email}\",\"validations\":{\"email\":{},\"length\":{\"max\":255}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"firstName\",\"displayName\":\"${firstName}\",\"validations\":{\"length\":{\"max\":255},\"person-name-prohibited-characters\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false},{\"name\":\"lastName\",\"displayName\":\"${lastName}\",\"validations\":{\"length\":{\"max\":255},\"person-name-prohibited-characters\":{}},\"permissions\":{\"view\":[\"admin\",\"user\"],\"edit\":[\"admin\",\"user\"]},\"multivalued\":false}],\"groups\":[{\"name\":\"user-metadata\",\"displayHeader\":\"User metadata\",\"displayDescription\":\"Attributes, which refer to user metadata\"}]}'),
('73c03e9f-9017-4046-b7c6-f20bb0eb704d','e3bdc0dc-c1d8-464e-a103-e3f0d6aff4a2','certificate','MIICmzCCAYMCBgGh84GXbjANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTE5MTExMDE4WhcNMzYxMTE5MTExMTU4WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDeZmres3q/tEcVlnKYuwv3QOMFpTId/uOZV+VHL7mzRuzjzQfqWxLPXFeb+tgJbxyH5IPni3x/5jcDh46bTBTF1Cb6I1g1dDbcjmK8zcfl2W0gT4j4lwYBP7M4jmhDvQDFHKAgLlFKoM63Z79/h8iKgsqt9ZKw8XANtZvFsM7302D5xQP73MhTItpcmelKigRp67OkOBiET6ymdfE7mTqbUubg8Wg6fffoiutVIhNR42giN+KRQzP1jroWnryPI0q9Rk+RjWUu+Nyqpx3R4poF3kwHa/fbw2HMoOCLbbsZl8i9H+bm6ch6ZNw7sCMRUTemHuaYDk9cQQKF1qeghJWnAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAAewR393I7kb5/nOWXxhC9mNggrDiRVgLHtO1KJM+kYEU6xk8/aVZkefHKG05e/qNysdUBu+jHUyPmkWd2sajotaSyMZ0nIeVufGWv6WmjIGtxFc7Iyh2HvHkEFYmnMTW49i7f0ynJGlhmJd50UYdmTdaYikdTH2bH9muVGb95zyBr2axJrLU3iHPM1lYgmHYpdB1PClU6YLt/VjpfrbA22zL3OsugmP/xTnsVJ2i7bG5+J2vW29CM+6hwbMmoj55MLFnv9Jm+GE+AgOzvsndNU1CDoztEM+p+QitJyypT6IaQtplNFHn71VawuYJ4AUWkiTzT0gF52Sw9aerW7YISE='),
('74ab376f-f916-497e-8805-2f50ac8c94be','e3bdc0dc-c1d8-464e-a103-e3f0d6aff4a2','privateKey','MIIEpAIBAAKCAQEA3mZq3rN6v7RHFZZymLsL90DjBaUyHf7jmVflRy+5s0bs480H6lsSz1xXm/rYCW8ch+SD54t8f+Y3A4eOm0wUxdQm+iNYNXQ23I5ivM3H5dltIE+I+JcGAT+zOI5oQ70AxRygIC5RSqDOt2e/f4fIioLKrfWSsPFwDbWbxbDO99Ng+cUD+9zIUyLaXJnpSooEaeuzpDgYhE+spnXxO5k6m1Lm4PFoOn336IrrVSITUeNoIjfikUMz9Y66Fp68jyNKvUZPkY1lLvjcqqcd0eKaBd5MB2v328NhzKDgi227GZfIvR/m5unIemTcO7AjEVE3ph7mmA5PXEEChdanoISVpwIDAQABAoIBAAWiGnrhmO5aJqLJWMW9lyQAJL/z2z0fQ6ySqWAQOWftF/r9KoIpJGTUNfPheq9ifRqEE0M+KT0kG6ifOmF8n9oS8ZnMY2OXOfyELsQRgkq0Iyt6WEHTsXc+oc+A6+srUmWrv/KQucZmJFZI7nTQf6figDe/zKNmuiveub9cJyHn0KTEcQpdmusL3/RNeuJpJu/a5rkA6eUbyrY2BAb/bEZo9QHcf9l2aE5aUPQyo44CQFpe/lb+23OEbnLq1th+vKEDHxiN8sRwaA50yGVlu1B4hNg0ZGcLcJnbS2k/8HIvFqAW8dorrmATdevS9b82DY+cNhQ0Mi0wYwYSvpW4MsECgYEA/aUSJZ8mLQNGhHAkJvugzXo/wOmNxHDhZZRcGv21rvCe9KJaKlmocCf4/myWDEGco0kyPyF8sl5YB09I+4HfKeMKBfPXZqa7YOQbFD/nxqCMWZXJyW0MHuv9aJ0jXppHZJKS9/0MRo3BPCQJNPiiEp1UDdXD4AoLuSqNykINyVkCgYEA4HcTcCB4Guct6o+1a/axfRqRpGbT1BKNw/xl+7bhMLRh/iWvCSRXaqRoFdnOEhE7TRRXknl176TNhxTck4GcKsLVQQemrVq4KehYZcOeL5YUDrVMV9l1T6G78pp/JoCem8+g/YvdbF8X58JjcwFGKHqjuTwUZnis7RBe+HCKdv8CgYByAY0bjeIp30wF4SXOw9EuKmGXgyKuhhI5hyqzExBjllHMIWEnoe78omrfaM00qxUNq6vDBnk27wLgHjnumhxFhoAN1uEdiZm1XjHxsxupgqYy6gmt2K7XAzl+mQq5zdyDDwKyJnIrEDInpwbgYVTvyvlp0ohdHgbQ7piWrYPm2QKBgQCr1TxCJ/kJz1PtLppZzf5NoRtBWZ5ryNBR6lQ//94gJNancj2up+1rq/QqVhRU7HATL7FiZi0MiYL1F9lL6nqcmY4bPDoylzJIkp+pN7lPAHrWT5/j2IrfrRZuQCt6VBgXezjpIDsfjSSFvN/Y2G7W6huP4BhV4aevy0qIsc6uDQKBgQDCa+rlJj6DYutNlPt8zAWfrfG0MUdYQTiffDNHHEADS7yar7gj/vh4irldAowECU8QuOnZsjraXx4XmewV30odgSut35q59KHmFs9crH6uo/CxrJR2MwfeY6m35ryTtvOHsNPx8fMSg4FZk+qCWHE/flD3KY8aaHCzEfJFCdJpyQ=='),
('75b02a4d-0e9b-4b19-ad2e-0ed0e01b028d','f10aafe4-ff67-45c1-a875-c64d75078587','allowed-protocol-mapper-types','oidc-address-mapper'),
('79105d2b-30e6-4419-a34b-97e6835ffafc','f10aafe4-ff67-45c1-a875-c64d75078587','allowed-protocol-mapper-types','saml-user-property-mapper'),
('96413417-8907-427d-885d-dfbd9d9cc38c','fda2ca36-5ba4-49f0-9ade-8cae713c3d2f','priority','100'),
('978b2598-e299-4b7a-b944-26ea26a4b783','f10aafe4-ff67-45c1-a875-c64d75078587','allowed-protocol-mapper-types','oidc-usermodel-property-mapper'),
('97b59390-79e5-4241-8cf2-b4ab023b755a','cc81e575-7cd0-4395-8c62-35406e41acbe','algorithm','HS512'),
('9b3aca97-c58a-4f14-93c4-0242466fa25b','b3515541-61d7-411f-afe3-0c7a597a5535','host-sending-registration-request-must-match','true'),
('9b5a7fdf-bdad-4a4e-8473-cf99cdb2e085','cc81e575-7cd0-4395-8c62-35406e41acbe','secret','KKzofC64Kz7lJ4MC_uLE57HXe3h0Y9bdS2dXMkRi12-rCzOnAQojZx_rO3vF0p2CfeHdmQ1ZZTZArAEkbSqY2uAdaCWM1_6E35pD_QPLobHn85jlEyF0dKmwkGVgnADaQ0Nks8k_tygibM8Q55EqzMEXerJNLInwv7KaWBVXvRw'),
('b793bb53-a00f-4906-8fde-e74a296b21da','bacb6998-62e6-4c4b-bc2b-d232f8135a42','algorithm','RSA-OAEP'),
('c003a70e-2664-4a98-94b7-93d305c26db0','37040a72-b3dd-4110-be19-0daf4a1e3a98','allowed-protocol-mapper-types','oidc-usermodel-property-mapper'),
('c4c2d7ba-0d90-4fe5-8c19-287d5a979b66','f10aafe4-ff67-45c1-a875-c64d75078587','allowed-protocol-mapper-types','saml-role-list-mapper'),
('c57bfd94-4e71-4e71-afbb-ef053943f7ca','fda2ca36-5ba4-49f0-9ade-8cae713c3d2f','secret','0h7AZUrOYG-ixkrxzYYaUg'),
('d4edde1b-76f9-42a8-9970-63d9a9420b7d','37040a72-b3dd-4110-be19-0daf4a1e3a98','allowed-protocol-mapper-types','saml-user-property-mapper'),
('d929b52c-6aef-4b6d-bae2-714c3873de95','cc81e575-7cd0-4395-8c62-35406e41acbe','priority','100'),
('f22e7efd-e128-4f56-9045-8495ab6be43b','37040a72-b3dd-4110-be19-0daf4a1e3a98','allowed-protocol-mapper-types','oidc-usermodel-attribute-mapper'),
('f4c7a3a8-cb7b-4932-90c9-d347d2d5cd26','b3515541-61d7-411f-afe3-0c7a597a5535','client-uris-must-match','true'),
('f539c1a5-24f5-4ea6-bf67-64e091db7a45','523e60a9-8fb5-4dee-ad35-facfff5db108','allow-default-scopes','true');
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
('146e6e5c-979b-4f97-b311-5d11ebf963f1','94dba7b4-991e-4653-b0c9-913148af047d'),
('7de16d6d-2fae-47bd-8cc2-933347d21e5f','111fce65-7ac6-4759-ac9e-1383f091d73e'),
('7de16d6d-2fae-47bd-8cc2-933347d21e5f','32e486ba-36c5-46db-8f17-2e809908c5ff'),
('7de16d6d-2fae-47bd-8cc2-933347d21e5f','48ce6f8c-fa14-442e-85d1-66bd9d03f556'),
('7de16d6d-2fae-47bd-8cc2-933347d21e5f','658be9ef-3545-4939-ab6c-7d7ebdbac0c5'),
('7de16d6d-2fae-47bd-8cc2-933347d21e5f','694703c6-4d38-498c-8bed-2315d5274422'),
('7de16d6d-2fae-47bd-8cc2-933347d21e5f','71361126-32c5-443e-92dc-cced747d5822'),
('7de16d6d-2fae-47bd-8cc2-933347d21e5f','7d1589b8-3e1b-4534-ae29-41b36d0c8b10'),
('7de16d6d-2fae-47bd-8cc2-933347d21e5f','7d3542b5-d1c0-4af7-b811-12c105c2bdef'),
('7de16d6d-2fae-47bd-8cc2-933347d21e5f','7fa8cbba-e495-4811-9769-9b22ac06f893'),
('7de16d6d-2fae-47bd-8cc2-933347d21e5f','a23bb253-216f-40d3-8c45-3604f25f8eec'),
('7de16d6d-2fae-47bd-8cc2-933347d21e5f','a44ec10d-01ef-4073-9505-b63c07c5dad8'),
('7de16d6d-2fae-47bd-8cc2-933347d21e5f','b90ad4cb-908e-4f51-a669-043f33a59aa0'),
('7de16d6d-2fae-47bd-8cc2-933347d21e5f','cc5fa044-0b8c-4824-a7db-f7fec6ac22af'),
('7de16d6d-2fae-47bd-8cc2-933347d21e5f','e031f36c-dadd-4a6c-a7de-b3867b79696f'),
('7de16d6d-2fae-47bd-8cc2-933347d21e5f','e2cd4454-1b83-4940-8e47-387043fd771f'),
('7de16d6d-2fae-47bd-8cc2-933347d21e5f','e3de6238-cd0a-4221-b6c6-5d0234ee80b9'),
('7de16d6d-2fae-47bd-8cc2-933347d21e5f','eca64893-9639-43b5-bc18-121531b15d3f'),
('7de16d6d-2fae-47bd-8cc2-933347d21e5f','ed5eee4d-ce9b-4e07-a0b7-83893b042a6d'),
('7de16d6d-2fae-47bd-8cc2-933347d21e5f','f601034f-0527-48ac-a8e2-766969547b51'),
('90b4c220-309e-48f1-972e-cff7d4dd0fad','7b55e9d0-9b4e-4779-b5b7-3004db09a918'),
('cc5fa044-0b8c-4824-a7db-f7fec6ac22af','a23bb253-216f-40d3-8c45-3604f25f8eec'),
('e958b276-de75-403a-bd69-dec593355357','517b8b86-b4a2-4a0a-a9ea-d1c7967284b2'),
('e958b276-de75-403a-bd69-dec593355357','6332e793-c90a-4fcb-98d2-eb60ad823f96'),
('e958b276-de75-403a-bd69-dec593355357','8ff0dc03-7998-4b55-a3f3-8d36a16422e9'),
('e958b276-de75-403a-bd69-dec593355357','90b4c220-309e-48f1-972e-cff7d4dd0fad'),
('eca64893-9639-43b5-bc18-121531b15d3f','7fa8cbba-e495-4811-9769-9b22ac06f893'),
('eca64893-9639-43b5-bc18-121531b15d3f','ed5eee4d-ce9b-4e07-a0b7-83893b042a6d');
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
('1.0.0.Final-KEYCLOAK-5461','sthorger@redhat.com','META-INF/jpa-changelog-1.0.0.Final.xml','2026-11-19 11:11:48',1,'EXECUTED','9:6f1016664e21e16d26517a4418f5e3df','createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.0.0.Final-KEYCLOAK-5461','sthorger@redhat.com','META-INF/db2-jpa-changelog-1.0.0.Final.xml','2026-11-19 11:11:48',2,'MARK_RAN','9:828775b1596a07d1200ba1d49e5e3941','createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.1.0.Beta1','sthorger@redhat.com','META-INF/jpa-changelog-1.1.0.Beta1.xml','2026-11-19 11:11:49',3,'EXECUTED','9:5f090e44a7d595883c1fb61f4b41fd38','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=CLIENT_ATTRIBUTES; createTable tableName=CLIENT_SESSION_NOTE; createTable tableName=APP_NODE_REGISTRATIONS; addColumn table...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.1.0.Final','sthorger@redhat.com','META-INF/jpa-changelog-1.1.0.Final.xml','2026-11-19 11:11:49',4,'EXECUTED','9:c07e577387a3d2c04d1adc9aaad8730e','renameColumn newColumnName=EVENT_TIME, oldColumnName=TIME, tableName=EVENT_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.2.0.Beta1','psilva@redhat.com','META-INF/jpa-changelog-1.2.0.Beta1.xml','2026-11-19 11:11:49',5,'EXECUTED','9:b68ce996c655922dbcd2fe6b6ae72686','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.2.0.Beta1','psilva@redhat.com','META-INF/db2-jpa-changelog-1.2.0.Beta1.xml','2026-11-19 11:11:49',6,'MARK_RAN','9:543b5c9989f024fe35c6f6c5a97de88e','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.2.0.RC1','bburke@redhat.com','META-INF/jpa-changelog-1.2.0.CR1.xml','2026-11-19 11:11:50',7,'EXECUTED','9:765afebbe21cf5bbca048e632df38336','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.2.0.RC1','bburke@redhat.com','META-INF/db2-jpa-changelog-1.2.0.CR1.xml','2026-11-19 11:11:50',8,'MARK_RAN','9:db4a145ba11a6fdaefb397f6dbf829a1','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.2.0.Final','keycloak','META-INF/jpa-changelog-1.2.0.Final.xml','2026-11-19 11:11:50',9,'EXECUTED','9:9d05c7be10cdb873f8bcb41bc3a8ab23','update tableName=CLIENT; update tableName=CLIENT; update tableName=CLIENT','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.3.0','bburke@redhat.com','META-INF/jpa-changelog-1.3.0.xml','2026-11-19 11:11:50',10,'EXECUTED','9:18593702353128d53111f9b1ff0b82b8','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=ADMI...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.4.0','bburke@redhat.com','META-INF/jpa-changelog-1.4.0.xml','2026-11-19 11:11:50',11,'EXECUTED','9:6122efe5f090e41a85c0f1c9e52cbb62','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.4.0','bburke@redhat.com','META-INF/db2-jpa-changelog-1.4.0.xml','2026-11-19 11:11:50',12,'MARK_RAN','9:e1ff28bf7568451453f844c5d54bb0b5','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.5.0','bburke@redhat.com','META-INF/jpa-changelog-1.5.0.xml','2026-11-19 11:11:50',13,'EXECUTED','9:7af32cd8957fbc069f796b61217483fd','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.6.1_from15','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 11:11:50',14,'EXECUTED','9:6005e15e84714cd83226bf7879f54190','addColumn tableName=REALM; addColumn tableName=KEYCLOAK_ROLE; addColumn tableName=CLIENT; createTable tableName=OFFLINE_USER_SESSION; createTable tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_US_SES_PK2, tableName=...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.6.1_from16-pre','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 11:11:50',15,'MARK_RAN','9:bf656f5a2b055d07f314431cae76f06c','delete tableName=OFFLINE_CLIENT_SESSION; delete tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.6.1_from16','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 11:11:50',16,'MARK_RAN','9:f8dadc9284440469dcf71e25ca6ab99b','dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_US_SES_PK, tableName=OFFLINE_USER_SESSION; dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_CL_SES_PK, tableName=OFFLINE_CLIENT_SESSION; addColumn tableName=OFFLINE_USER_SESSION; update tableName=OF...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.6.1','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-19 11:11:50',17,'EXECUTED','9:d41d8cd98f00b204e9800998ecf8427e','empty','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.7.0','bburke@redhat.com','META-INF/jpa-changelog-1.7.0.xml','2026-11-19 11:11:51',18,'EXECUTED','9:3368ff0be4c2855ee2dd9ca813b38d8e','createTable tableName=KEYCLOAK_GROUP; createTable tableName=GROUP_ROLE_MAPPING; createTable tableName=GROUP_ATTRIBUTE; createTable tableName=USER_GROUP_MEMBERSHIP; createTable tableName=REALM_DEFAULT_GROUPS; addColumn tableName=IDENTITY_PROVIDER; ...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.8.0','mposolda@redhat.com','META-INF/jpa-changelog-1.8.0.xml','2026-11-19 11:11:51',19,'EXECUTED','9:8ac2fb5dd030b24c0570a763ed75ed20','addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.8.0-2','keycloak','META-INF/jpa-changelog-1.8.0.xml','2026-11-19 11:11:51',20,'EXECUTED','9:f91ddca9b19743db60e3057679810e6c','dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.8.0','mposolda@redhat.com','META-INF/db2-jpa-changelog-1.8.0.xml','2026-11-19 11:11:51',21,'MARK_RAN','9:831e82914316dc8a57dc09d755f23c51','addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.8.0-2','keycloak','META-INF/db2-jpa-changelog-1.8.0.xml','2026-11-19 11:11:51',22,'MARK_RAN','9:f91ddca9b19743db60e3057679810e6c','dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.9.0','mposolda@redhat.com','META-INF/jpa-changelog-1.9.0.xml','2026-11-19 11:11:51',23,'EXECUTED','9:bc3d0f9e823a69dc21e23e94c7a94bb1','update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=REALM; update tableName=REALM; customChange; dr...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.9.1','keycloak','META-INF/jpa-changelog-1.9.1.xml','2026-11-19 11:11:51',24,'EXECUTED','9:c9999da42f543575ab790e76439a2679','modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=PUBLIC_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.9.1','keycloak','META-INF/db2-jpa-changelog-1.9.1.xml','2026-11-19 11:11:51',25,'MARK_RAN','9:0d6c65c6f58732d81569e77b10ba301d','modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('1.9.2','keycloak','META-INF/jpa-changelog-1.9.2.xml','2026-11-19 11:11:51',26,'EXECUTED','9:fc576660fc016ae53d2d4778d84d86d0','createIndex indexName=IDX_USER_EMAIL, tableName=USER_ENTITY; createIndex indexName=IDX_USER_ROLE_MAPPING, tableName=USER_ROLE_MAPPING; createIndex indexName=IDX_USER_GROUP_MAPPING, tableName=USER_GROUP_MEMBERSHIP; createIndex indexName=IDX_USER_CO...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('authz-2.0.0','psilva@redhat.com','META-INF/jpa-changelog-authz-2.0.0.xml','2026-11-19 11:11:51',27,'EXECUTED','9:43ed6b0da89ff77206289e87eaa9c024','createTable tableName=RESOURCE_SERVER; addPrimaryKey constraintName=CONSTRAINT_FARS, tableName=RESOURCE_SERVER; addUniqueConstraint constraintName=UK_AU8TT6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER; createTable tableName=RESOURCE_SERVER_RESOU...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('authz-2.5.1','psilva@redhat.com','META-INF/jpa-changelog-authz-2.5.1.xml','2026-11-19 11:11:51',28,'EXECUTED','9:44bae577f551b3738740281eceb4ea70','update tableName=RESOURCE_SERVER_POLICY','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('2.1.0-KEYCLOAK-5461','bburke@redhat.com','META-INF/jpa-changelog-2.1.0.xml','2026-11-19 11:11:51',29,'EXECUTED','9:bd88e1f833df0420b01e114533aee5e8','createTable tableName=BROKER_LINK; createTable tableName=FED_USER_ATTRIBUTE; createTable tableName=FED_USER_CONSENT; createTable tableName=FED_USER_CONSENT_ROLE; createTable tableName=FED_USER_CONSENT_PROT_MAPPER; createTable tableName=FED_USER_CR...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('2.2.0','bburke@redhat.com','META-INF/jpa-changelog-2.2.0.xml','2026-11-19 11:11:52',30,'EXECUTED','9:a7022af5267f019d020edfe316ef4371','addColumn tableName=ADMIN_EVENT_ENTITY; createTable tableName=CREDENTIAL_ATTRIBUTE; createTable tableName=FED_CREDENTIAL_ATTRIBUTE; modifyDataType columnName=VALUE, tableName=CREDENTIAL; addForeignKeyConstraint baseTableName=FED_CREDENTIAL_ATTRIBU...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('2.3.0','bburke@redhat.com','META-INF/jpa-changelog-2.3.0.xml','2026-11-19 11:11:52',31,'EXECUTED','9:fc155c394040654d6a79227e56f5e25a','createTable tableName=FEDERATED_USER; addPrimaryKey constraintName=CONSTR_FEDERATED_USER, tableName=FEDERATED_USER; dropDefaultValue columnName=TOTP, tableName=USER_ENTITY; dropColumn columnName=TOTP, tableName=USER_ENTITY; addColumn tableName=IDE...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('2.4.0','bburke@redhat.com','META-INF/jpa-changelog-2.4.0.xml','2026-11-19 11:11:52',32,'EXECUTED','9:eac4ffb2a14795e5dc7b426063e54d88','customChange','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('2.5.0','bburke@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 11:11:52',33,'EXECUTED','9:54937c05672568c4c64fc9524c1e9462','customChange; modifyDataType columnName=USER_ID, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('2.5.0-unicode-oracle','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 11:11:52',34,'MARK_RAN','9:3a32bace77c84d7678d035a7f5a8084e','modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('2.5.0-unicode-other-dbs','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 11:11:52',35,'EXECUTED','9:33d72168746f81f98ae3a1e8e0ca3554','modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('2.5.0-duplicate-email-support','slawomir@dabek.name','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 11:11:52',36,'EXECUTED','9:61b6d3d7a4c0e0024b0c839da283da0c','addColumn tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('2.5.0-unique-group-names','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-19 11:11:52',37,'EXECUTED','9:8dcac7bdf7378e7d823cdfddebf72fda','addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('2.5.1','bburke@redhat.com','META-INF/jpa-changelog-2.5.1.xml','2026-11-19 11:11:52',38,'EXECUTED','9:a2b870802540cb3faa72098db5388af3','addColumn tableName=FED_USER_CONSENT','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('3.0.0','bburke@redhat.com','META-INF/jpa-changelog-3.0.0.xml','2026-11-19 11:11:52',39,'EXECUTED','9:132a67499ba24bcc54fb5cbdcfe7e4c0','addColumn tableName=IDENTITY_PROVIDER','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('3.2.0-fix','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 11:11:52',40,'MARK_RAN','9:938f894c032f5430f2b0fafb1a243462','addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('3.2.0-fix-with-keycloak-5416','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 11:11:52',41,'MARK_RAN','9:845c332ff1874dc5d35974b0babf3006','dropIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS; addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS; createIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('3.2.0-fix-offline-sessions','hmlnarik','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 11:11:52',42,'EXECUTED','9:fc86359c079781adc577c5a217e4d04c','customChange','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('3.2.0-fixed','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-19 11:11:52',43,'EXECUTED','9:59a64800e3c0d09b825f8a3b444fa8f4','addColumn tableName=REALM; dropPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_PK2, tableName=OFFLINE_CLIENT_SESSION; dropColumn columnName=CLIENT_SESSION_ID, tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_P...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('3.3.0','keycloak','META-INF/jpa-changelog-3.3.0.xml','2026-11-19 11:11:52',44,'EXECUTED','9:d48d6da5c6ccf667807f633fe489ce88','addColumn tableName=USER_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('authz-3.4.0.CR1-resource-server-pk-change-part1','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 11:11:52',45,'EXECUTED','9:dde36f7973e80d71fceee683bc5d2951','addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_RESOURCE; addColumn tableName=RESOURCE_SERVER_SCOPE','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('authz-3.4.0.CR1-resource-server-pk-change-part2-KEYCLOAK-6095','hmlnarik@redhat.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 11:11:52',46,'EXECUTED','9:b855e9b0a406b34fa323235a0cf4f640','customChange','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('authz-3.4.0.CR1-resource-server-pk-change-part3-fixed','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 11:11:52',47,'MARK_RAN','9:51abbacd7b416c50c4421a8cabf7927e','dropIndex indexName=IDX_RES_SERV_POL_RES_SERV, tableName=RESOURCE_SERVER_POLICY; dropIndex indexName=IDX_RES_SRV_RES_RES_SRV, tableName=RESOURCE_SERVER_RESOURCE; dropIndex indexName=IDX_RES_SRV_SCOPE_RES_SRV, tableName=RESOURCE_SERVER_SCOPE','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('authz-3.4.0.CR1-resource-server-pk-change-part3-fixed-nodropindex','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 11:11:53',48,'EXECUTED','9:bdc99e567b3398bac83263d375aad143','addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_POLICY; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_RESOURCE; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, ...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('authn-3.4.0.CR1-refresh-token-max-reuse','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-19 11:11:53',49,'EXECUTED','9:d198654156881c46bfba39abd7769e69','addColumn tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('3.4.0','keycloak','META-INF/jpa-changelog-3.4.0.xml','2026-11-19 11:11:53',50,'EXECUTED','9:cfdd8736332ccdd72c5256ccb42335db','addPrimaryKey constraintName=CONSTRAINT_REALM_DEFAULT_ROLES, tableName=REALM_DEFAULT_ROLES; addPrimaryKey constraintName=CONSTRAINT_COMPOSITE_ROLE, tableName=COMPOSITE_ROLE; addPrimaryKey constraintName=CONSTR_REALM_DEFAULT_GROUPS, tableName=REALM...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('3.4.0-KEYCLOAK-5230','hmlnarik@redhat.com','META-INF/jpa-changelog-3.4.0.xml','2026-11-19 11:11:53',51,'EXECUTED','9:7c84de3d9bd84d7f077607c1a4dcb714','createIndex indexName=IDX_FU_ATTRIBUTE, tableName=FED_USER_ATTRIBUTE; createIndex indexName=IDX_FU_CONSENT, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CONSENT_RU, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CREDENTIAL, t...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('3.4.1','psilva@redhat.com','META-INF/jpa-changelog-3.4.1.xml','2026-11-19 11:11:53',52,'EXECUTED','9:5a6bb36cbefb6a9d6928452c0852af2d','modifyDataType columnName=VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('3.4.2','keycloak','META-INF/jpa-changelog-3.4.2.xml','2026-11-19 11:11:53',53,'EXECUTED','9:8f23e334dbc59f82e0a328373ca6ced0','update tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('3.4.2-KEYCLOAK-5172','mkanis@redhat.com','META-INF/jpa-changelog-3.4.2.xml','2026-11-19 11:11:53',54,'EXECUTED','9:9156214268f09d970cdf0e1564d866af','update tableName=CLIENT','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('4.0.0-KEYCLOAK-6335','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 11:11:53',55,'EXECUTED','9:db806613b1ed154826c02610b7dbdf74','createTable tableName=CLIENT_AUTH_FLOW_BINDINGS; addPrimaryKey constraintName=C_CLI_FLOW_BIND, tableName=CLIENT_AUTH_FLOW_BINDINGS','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('4.0.0-CLEANUP-UNUSED-TABLE','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 11:11:53',56,'EXECUTED','9:229a041fb72d5beac76bb94a5fa709de','dropTable tableName=CLIENT_IDENTITY_PROV_MAPPING','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('4.0.0-KEYCLOAK-6228','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 11:11:53',57,'EXECUTED','9:079899dade9c1e683f26b2aa9ca6ff04','dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; dropNotNullConstraint columnName=CLIENT_ID, tableName=USER_CONSENT; addColumn tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHO...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('4.0.0-KEYCLOAK-5579-fixed','mposolda@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-19 11:11:54',58,'EXECUTED','9:139b79bcbbfe903bb1c2d2a4dbf001d9','dropForeignKeyConstraint baseTableName=CLIENT_TEMPLATE_ATTRIBUTES, constraintName=FK_CL_TEMPL_ATTR_TEMPL; renameTable newTableName=CLIENT_SCOPE_ATTRIBUTES, oldTableName=CLIENT_TEMPLATE_ATTRIBUTES; renameColumn newColumnName=SCOPE_ID, oldColumnName...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('authz-4.0.0.CR1','psilva@redhat.com','META-INF/jpa-changelog-authz-4.0.0.CR1.xml','2026-11-19 11:11:54',59,'EXECUTED','9:b55738ad889860c625ba2bf483495a04','createTable tableName=RESOURCE_SERVER_PERM_TICKET; addPrimaryKey constraintName=CONSTRAINT_FAPMT, tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRHO213XCX4WNKOG82SSPMT...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('authz-4.0.0.Beta3','psilva@redhat.com','META-INF/jpa-changelog-authz-4.0.0.Beta3.xml','2026-11-19 11:11:54',60,'EXECUTED','9:e0057eac39aa8fc8e09ac6cfa4ae15fe','addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRPO2128CX4WNKOG82SSRFY, referencedTableName=RESOURCE_SERVER_POLICY','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('authz-4.2.0.Final','mhajas@redhat.com','META-INF/jpa-changelog-authz-4.2.0.Final.xml','2026-11-19 11:11:54',61,'EXECUTED','9:42a33806f3a0443fe0e7feeec821326c','createTable tableName=RESOURCE_URIS; addForeignKeyConstraint baseTableName=RESOURCE_URIS, constraintName=FK_RESOURCE_SERVER_URIS, referencedTableName=RESOURCE_SERVER_RESOURCE; customChange; dropColumn columnName=URI, tableName=RESOURCE_SERVER_RESO...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('authz-4.2.0.Final-KEYCLOAK-9944','hmlnarik@redhat.com','META-INF/jpa-changelog-authz-4.2.0.Final.xml','2026-11-19 11:11:54',62,'EXECUTED','9:9968206fca46eecc1f51db9c024bfe56','addPrimaryKey constraintName=CONSTRAINT_RESOUR_URIS_PK, tableName=RESOURCE_URIS','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('4.2.0-KEYCLOAK-6313','wadahiro@gmail.com','META-INF/jpa-changelog-4.2.0.xml','2026-11-19 11:11:54',63,'EXECUTED','9:92143a6daea0a3f3b8f598c97ce55c3d','addColumn tableName=REQUIRED_ACTION_PROVIDER','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('4.3.0-KEYCLOAK-7984','wadahiro@gmail.com','META-INF/jpa-changelog-4.3.0.xml','2026-11-19 11:11:54',64,'EXECUTED','9:82bab26a27195d889fb0429003b18f40','update tableName=REQUIRED_ACTION_PROVIDER','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('4.6.0-KEYCLOAK-7950','psilva@redhat.com','META-INF/jpa-changelog-4.6.0.xml','2026-11-19 11:11:54',65,'EXECUTED','9:e590c88ddc0b38b0ae4249bbfcb5abc3','update tableName=RESOURCE_SERVER_RESOURCE','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('4.6.0-KEYCLOAK-8377','keycloak','META-INF/jpa-changelog-4.6.0.xml','2026-11-19 11:11:54',66,'EXECUTED','9:5c1f475536118dbdc38d5d7977950cc0','createTable tableName=ROLE_ATTRIBUTE; addPrimaryKey constraintName=CONSTRAINT_ROLE_ATTRIBUTE_PK, tableName=ROLE_ATTRIBUTE; addForeignKeyConstraint baseTableName=ROLE_ATTRIBUTE, constraintName=FK_ROLE_ATTRIBUTE_ID, referencedTableName=KEYCLOAK_ROLE...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('4.6.0-KEYCLOAK-8555','gideonray@gmail.com','META-INF/jpa-changelog-4.6.0.xml','2026-11-19 11:11:54',67,'EXECUTED','9:e7c9f5f9c4d67ccbbcc215440c718a17','createIndex indexName=IDX_COMPONENT_PROVIDER_TYPE, tableName=COMPONENT','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('4.7.0-KEYCLOAK-1267','sguilhen@redhat.com','META-INF/jpa-changelog-4.7.0.xml','2026-11-19 11:11:54',68,'EXECUTED','9:88e0bfdda924690d6f4e430c53447dd5','addColumn tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('4.7.0-KEYCLOAK-7275','keycloak','META-INF/jpa-changelog-4.7.0.xml','2026-11-19 11:11:54',69,'EXECUTED','9:f53177f137e1c46b6a88c59ec1cb5218','renameColumn newColumnName=CREATED_ON, oldColumnName=LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION; addNotNullConstraint columnName=CREATED_ON, tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_USER_SESSION; customChange; createIn...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('4.8.0-KEYCLOAK-8835','sguilhen@redhat.com','META-INF/jpa-changelog-4.8.0.xml','2026-11-19 11:11:54',70,'EXECUTED','9:a74d33da4dc42a37ec27121580d1459f','addNotNullConstraint columnName=SSO_MAX_LIFESPAN_REMEMBER_ME, tableName=REALM; addNotNullConstraint columnName=SSO_IDLE_TIMEOUT_REMEMBER_ME, tableName=REALM','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('authz-7.0.0-KEYCLOAK-10443','psilva@redhat.com','META-INF/jpa-changelog-authz-7.0.0.xml','2026-11-19 11:11:54',71,'EXECUTED','9:fd4ade7b90c3b67fae0bfcfcb42dfb5f','addColumn tableName=RESOURCE_SERVER','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('8.0.0-adding-credential-columns','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 11:11:54',72,'EXECUTED','9:aa072ad090bbba210d8f18781b8cebf4','addColumn tableName=CREDENTIAL; addColumn tableName=FED_USER_CREDENTIAL','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('8.0.0-updating-credential-data-not-oracle-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 11:11:54',73,'EXECUTED','9:1ae6be29bab7c2aa376f6983b932be37','update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('8.0.0-updating-credential-data-oracle-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 11:11:54',74,'MARK_RAN','9:14706f286953fc9a25286dbd8fb30d97','update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('8.0.0-credential-cleanup-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 11:11:54',75,'EXECUTED','9:2b9cc12779be32c5b40e2e67711a218b','dropDefaultValue columnName=COUNTER, tableName=CREDENTIAL; dropDefaultValue columnName=DIGITS, tableName=CREDENTIAL; dropDefaultValue columnName=PERIOD, tableName=CREDENTIAL; dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; dropColumn ...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('8.0.0-resource-tag-support','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-19 11:11:54',76,'EXECUTED','9:91fa186ce7a5af127a2d7a91ee083cc5','addColumn tableName=MIGRATION_MODEL; createIndex indexName=IDX_UPDATE_TIME, tableName=MIGRATION_MODEL','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('9.0.0-always-display-client','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 11:11:54',77,'EXECUTED','9:6335e5c94e83a2639ccd68dd24e2e5ad','addColumn tableName=CLIENT','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('9.0.0-drop-constraints-for-column-increase','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 11:11:54',78,'MARK_RAN','9:6bdb5658951e028bfe16fa0a8228b530','dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5PMT, tableName=RESOURCE_SERVER_PERM_TICKET; dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER_RESOURCE; dropPrimaryKey constraintName=CONSTRAINT_O...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('9.0.0-increase-column-size-federated-fk','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 11:11:54',79,'EXECUTED','9:d5bc15a64117ccad481ce8792d4c608f','modifyDataType columnName=CLIENT_ID, tableName=FED_USER_CONSENT; modifyDataType columnName=CLIENT_REALM_CONSTRAINT, tableName=KEYCLOAK_ROLE; modifyDataType columnName=OWNER, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=CLIENT_ID, ta...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('9.0.0-recreate-constraints-after-column-increase','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-19 11:11:54',80,'MARK_RAN','9:077cba51999515f4d3e7ad5619ab592c','addNotNullConstraint columnName=CLIENT_ID, tableName=OFFLINE_CLIENT_SESSION; addNotNullConstraint columnName=OWNER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNullConstraint columnName=REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNull...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('9.0.1-add-index-to-client.client_id','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 11:11:54',81,'EXECUTED','9:be969f08a163bf47c6b9e9ead8ac2afb','createIndex indexName=IDX_CLIENT_ID, tableName=CLIENT','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('9.0.1-KEYCLOAK-12579-drop-constraints','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 11:11:54',82,'MARK_RAN','9:6d3bb4408ba5a72f39bd8a0b301ec6e3','dropUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('9.0.1-KEYCLOAK-12579-add-not-null-constraint','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 11:11:54',83,'EXECUTED','9:966bda61e46bebf3cc39518fbed52fa7','addNotNullConstraint columnName=PARENT_GROUP, tableName=KEYCLOAK_GROUP','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('9.0.1-KEYCLOAK-12579-recreate-constraints','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 11:11:54',84,'MARK_RAN','9:8dcac7bdf7378e7d823cdfddebf72fda','addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('9.0.1-add-index-to-events','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-19 11:11:54',85,'EXECUTED','9:7d93d602352a30c0c317e6a609b56599','createIndex indexName=IDX_EVENT_TIME, tableName=EVENT_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('map-remove-ri','keycloak','META-INF/jpa-changelog-11.0.0.xml','2026-11-19 11:11:54',86,'EXECUTED','9:71c5969e6cdd8d7b6f47cebc86d37627','dropForeignKeyConstraint baseTableName=REALM, constraintName=FK_TRAF444KK6QRKMS7N56AIWQ5Y; dropForeignKeyConstraint baseTableName=KEYCLOAK_ROLE, constraintName=FK_KJHO5LE2C0RAL09FL8CM9WFW9','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('map-remove-ri','keycloak','META-INF/jpa-changelog-12.0.0.xml','2026-11-19 11:11:54',87,'EXECUTED','9:a9ba7d47f065f041b7da856a81762021','dropForeignKeyConstraint baseTableName=REALM_DEFAULT_GROUPS, constraintName=FK_DEF_GROUPS_GROUP; dropForeignKeyConstraint baseTableName=REALM_DEFAULT_ROLES, constraintName=FK_H4WPD7W4HSOOLNI3H0SW7BTJE; dropForeignKeyConstraint baseTableName=CLIENT...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('12.1.0-add-realm-localization-table','keycloak','META-INF/jpa-changelog-12.0.0.xml','2026-11-19 11:11:54',88,'EXECUTED','9:fffabce2bc01e1a8f5110d5278500065','createTable tableName=REALM_LOCALIZATIONS; addPrimaryKey tableName=REALM_LOCALIZATIONS','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('default-roles','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:11:54',89,'EXECUTED','9:fa8a5b5445e3857f4b010bafb5009957','addColumn tableName=REALM; customChange','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('default-roles-cleanup','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:11:54',90,'EXECUTED','9:67ac3241df9a8582d591c5ed87125f39','dropTable tableName=REALM_DEFAULT_ROLES; dropTable tableName=CLIENT_DEFAULT_ROLES','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('13.0.0-KEYCLOAK-16844','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:11:54',91,'EXECUTED','9:ad1194d66c937e3ffc82386c050ba089','createIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('map-remove-ri-13.0.0','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:11:54',92,'EXECUTED','9:d9be619d94af5a2f5d07b9f003543b91','dropForeignKeyConstraint baseTableName=DEFAULT_CLIENT_SCOPE, constraintName=FK_R_DEF_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SCOPE_CLIENT, constraintName=FK_C_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SC...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('13.0.0-KEYCLOAK-17992-drop-constraints','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:11:54',93,'MARK_RAN','9:544d201116a0fcc5a5da0925fbbc3bde','dropPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CLSCOPE_CL, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CL_CLSCOPE, tableName=CLIENT_SCOPE_CLIENT','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('13.0.0-increase-column-size-federated','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:11:54',94,'EXECUTED','9:43c0c1055b6761b4b3e89de76d612ccf','modifyDataType columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; modifyDataType columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('13.0.0-KEYCLOAK-17992-recreate-constraints','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:11:54',95,'MARK_RAN','9:8bd711fd0330f4fe980494ca43ab1139','addNotNullConstraint columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; addNotNullConstraint columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT; addPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; createIndex indexName=...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('json-string-accomodation-fixed','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-19 11:11:54',96,'EXECUTED','9:e07d2bc0970c348bb06fb63b1f82ddbf','addColumn tableName=REALM_ATTRIBUTE; update tableName=REALM_ATTRIBUTE; dropColumn columnName=VALUE, tableName=REALM_ATTRIBUTE; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=REALM_ATTRIBUTE','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('14.0.0-KEYCLOAK-11019','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:11:54',97,'EXECUTED','9:24fb8611e97f29989bea412aa38d12b7','createIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USER, tableName=OFFLINE_USER_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('14.0.0-KEYCLOAK-18286','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:11:54',98,'MARK_RAN','9:259f89014ce2506ee84740cbf7163aa7','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('14.0.0-KEYCLOAK-18286-revert','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:11:54',99,'MARK_RAN','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('14.0.0-KEYCLOAK-18286-supported-dbs','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:11:54',100,'EXECUTED','9:bd2bd0fc7768cf0845ac96a8786fa735','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('14.0.0-KEYCLOAK-18286-unsupported-dbs','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:11:54',101,'MARK_RAN','9:d3d977031d431db16e2c181ce49d73e9','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('KEYCLOAK-17267-add-index-to-user-attributes','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:11:55',102,'EXECUTED','9:0b305d8d1277f3a89a0a53a659ad274c','createIndex indexName=IDX_USER_ATTRIBUTE_NAME, tableName=USER_ATTRIBUTE','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('KEYCLOAK-18146-add-saml-art-binding-identifier','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-19 11:11:55',103,'EXECUTED','9:2c374ad2cdfe20e2905a84c8fac48460','customChange','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('15.0.0-KEYCLOAK-18467','keycloak','META-INF/jpa-changelog-15.0.0.xml','2026-11-19 11:11:55',104,'EXECUTED','9:47a760639ac597360a8219f5b768b4de','addColumn tableName=REALM_LOCALIZATIONS; update tableName=REALM_LOCALIZATIONS; dropColumn columnName=TEXTS, tableName=REALM_LOCALIZATIONS; renameColumn newColumnName=TEXTS, oldColumnName=TEXTS_NEW, tableName=REALM_LOCALIZATIONS; addNotNullConstrai...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('17.0.0-9562','keycloak','META-INF/jpa-changelog-17.0.0.xml','2026-11-19 11:11:55',105,'EXECUTED','9:a6272f0576727dd8cad2522335f5d99e','createIndex indexName=IDX_USER_SERVICE_ACCOUNT, tableName=USER_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('18.0.0-10625-IDX_ADMIN_EVENT_TIME','keycloak','META-INF/jpa-changelog-18.0.0.xml','2026-11-19 11:11:55',106,'EXECUTED','9:015479dbd691d9cc8669282f4828c41d','createIndex indexName=IDX_ADMIN_EVENT_TIME, tableName=ADMIN_EVENT_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('18.0.15-30992-index-consent','keycloak','META-INF/jpa-changelog-18.0.15.xml','2026-11-19 11:11:55',107,'EXECUTED','9:80071ede7a05604b1f4906f3bf3b00f0','createIndex indexName=IDX_USCONSENT_SCOPE_ID, tableName=USER_CONSENT_CLIENT_SCOPE','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('19.0.0-10135','keycloak','META-INF/jpa-changelog-19.0.0.xml','2026-11-19 11:11:55',108,'EXECUTED','9:9518e495fdd22f78ad6425cc30630221','customChange','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('20.0.0-12964-supported-dbs','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-19 11:11:55',109,'EXECUTED','9:f2e1331a71e0aa85e5608fe42f7f681c','createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('20.0.0-12964-unsupported-dbs','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-19 11:11:55',110,'MARK_RAN','9:1a6fcaa85e20bdeae0a9ce49b41946a5','createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('client-attributes-string-accomodation-fixed','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-19 11:11:55',111,'EXECUTED','9:3f332e13e90739ed0c35b0b25b7822ca','addColumn tableName=CLIENT_ATTRIBUTES; update tableName=CLIENT_ATTRIBUTES; dropColumn columnName=VALUE, tableName=CLIENT_ATTRIBUTES; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('21.0.2-17277','keycloak','META-INF/jpa-changelog-21.0.2.xml','2026-11-19 11:11:55',112,'EXECUTED','9:7ee1f7a3fb8f5588f171fb9a6ab623c0','customChange','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('21.1.0-19404','keycloak','META-INF/jpa-changelog-21.1.0.xml','2026-11-19 11:11:55',113,'EXECUTED','9:3d7e830b52f33676b9d64f7f2b2ea634','modifyDataType columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=LOGIC, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=POLICY_ENFORCE_MODE, tableName=RESOURCE_SERVER','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('21.1.0-19404-2','keycloak','META-INF/jpa-changelog-21.1.0.xml','2026-11-19 11:11:55',114,'MARK_RAN','9:627d032e3ef2c06c0e1f73d2ae25c26c','addColumn tableName=RESOURCE_SERVER_POLICY; update tableName=RESOURCE_SERVER_POLICY; dropColumn columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; renameColumn newColumnName=DECISION_STRATEGY, oldColumnName=DECISION_STRATEGY_NEW, tabl...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('22.0.0-17484-updated','keycloak','META-INF/jpa-changelog-22.0.0.xml','2026-11-19 11:11:55',115,'EXECUTED','9:90af0bfd30cafc17b9f4d6eccd92b8b3','customChange','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('22.0.5-24031','keycloak','META-INF/jpa-changelog-22.0.0.xml','2026-11-19 11:11:55',116,'MARK_RAN','9:a60d2d7b315ec2d3eba9e2f145f9df28','customChange','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('23.0.0-12062','keycloak','META-INF/jpa-changelog-23.0.0.xml','2026-11-19 11:11:55',117,'EXECUTED','9:2168fbe728fec46ae9baf15bf80927b8','addColumn tableName=COMPONENT_CONFIG; update tableName=COMPONENT_CONFIG; dropColumn columnName=VALUE, tableName=COMPONENT_CONFIG; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=COMPONENT_CONFIG','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('23.0.0-17258','keycloak','META-INF/jpa-changelog-23.0.0.xml','2026-11-19 11:11:55',118,'EXECUTED','9:36506d679a83bbfda85a27ea1864dca8','addColumn tableName=EVENT_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('24.0.0-9758','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 11:11:55',119,'EXECUTED','9:502c557a5189f600f0f445a9b49ebbce','addColumn tableName=USER_ATTRIBUTE; addColumn tableName=FED_USER_ATTRIBUTE; createIndex indexName=USER_ATTR_LONG_VALUES, tableName=USER_ATTRIBUTE; createIndex indexName=FED_USER_ATTR_LONG_VALUES, tableName=FED_USER_ATTRIBUTE; createIndex indexName...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('24.0.0-9758-2','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 11:11:55',120,'EXECUTED','9:bf0fdee10afdf597a987adbf291db7b2','customChange','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('24.0.0-26618-drop-index-if-present','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 11:11:55',121,'EXECUTED','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('24.0.0-26618-reindex','keycloak','META-INF/jpa-changelog-24.0.0.xml','2026-11-19 11:11:55',122,'EXECUTED','9:bd2bd0fc7768cf0845ac96a8786fa735','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('24.0.2-27228','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-19 11:11:55',123,'EXECUTED','9:eaee11f6b8aa25d2cc6a84fb86fc6238','customChange','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('24.0.2-27967-drop-index-if-present','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-19 11:11:55',124,'MARK_RAN','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('24.0.2-27967-reindex','keycloak','META-INF/jpa-changelog-24.0.2.xml','2026-11-19 11:11:55',125,'MARK_RAN','9:d3d977031d431db16e2c181ce49d73e9','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('25.0.0-28265-tables','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:11:55',126,'EXECUTED','9:deda2df035df23388af95bbd36c17cef','addColumn tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_CLIENT_SESSION','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('25.0.0-28265-index-creation','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:11:55',127,'EXECUTED','9:3e96709818458ae49f3c679ae58d263a','createIndex indexName=IDX_OFFLINE_USS_BY_LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('25.0.0-28265-index-cleanup-uss-createdon','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:11:55',128,'EXECUTED','9:78ab4fc129ed5e8265dbcc3485fba92f','dropIndex indexName=IDX_OFFLINE_USS_CREATEDON, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('25.0.0-28265-index-cleanup-uss-preload','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:11:55',129,'EXECUTED','9:de5f7c1f7e10994ed8b62e621d20eaab','dropIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('25.0.0-28265-index-cleanup-uss-by-usersess','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:11:55',130,'EXECUTED','9:6eee220d024e38e89c799417ec33667f','dropIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('25.0.0-28265-index-cleanup-css-preload','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:11:55',131,'EXECUTED','9:5411d2fb2891d3e8d63ddb55dfa3c0c9','dropIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('25.0.0-28265-index-2-mysql','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:11:55',132,'EXECUTED','9:b7ef76036d3126bb83c2423bf4d449d6','createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('25.0.0-28265-index-2-not-mysql','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:11:55',133,'MARK_RAN','9:23396cf51ab8bc1ae6f0cac7f9f6fcf7','createIndex indexName=IDX_OFFLINE_USS_BY_BROKER_SESSION_ID, tableName=OFFLINE_USER_SESSION','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('25.0.0-org','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:11:55',134,'EXECUTED','9:5c859965c2c9b9c72136c360649af157','createTable tableName=ORG; addUniqueConstraint constraintName=UK_ORG_NAME, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_GROUP, tableName=ORG; createTable tableName=ORG_DOMAIN','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('unique-consentuser','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:11:55',135,'MARK_RAN','9:5857626a2ea8767e9a6c66bf3a2cb32f','customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('unique-consentuser-mysql','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:11:55',136,'EXECUTED','9:b79478aad5adaa1bc428e31563f55e8e','customChange; dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_LOCAL_CONSENT, tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_EXTERNAL_CONSENT, tableName=...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('25.0.0-28861-index-creation','keycloak','META-INF/jpa-changelog-25.0.0.xml','2026-11-19 11:11:55',137,'EXECUTED','9:b9acb58ac958d9ada0fe12a5d4794ab1','createIndex indexName=IDX_PERM_TICKET_REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; createIndex indexName=IDX_PERM_TICKET_OWNER, tableName=RESOURCE_SERVER_PERM_TICKET','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('26.0.0-org-alias','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:11:55',138,'EXECUTED','9:6ef7d63e4412b3c2d66ed179159886a4','addColumn tableName=ORG; update tableName=ORG; addNotNullConstraint columnName=ALIAS, tableName=ORG; addUniqueConstraint constraintName=UK_ORG_ALIAS, tableName=ORG','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('26.0.0-org-group','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:11:55',139,'EXECUTED','9:da8e8087d80ef2ace4f89d8c5b9ca223','addColumn tableName=KEYCLOAK_GROUP; update tableName=KEYCLOAK_GROUP; addNotNullConstraint columnName=TYPE, tableName=KEYCLOAK_GROUP; customChange','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('26.0.0-org-indexes','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:11:55',140,'EXECUTED','9:79b05dcd610a8c7f25ec05135eec0857','createIndex indexName=IDX_ORG_DOMAIN_ORG_ID, tableName=ORG_DOMAIN','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('26.0.0-org-group-membership','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:11:55',141,'EXECUTED','9:a6ace2ce583a421d89b01ba2a28dc2d4','addColumn tableName=USER_GROUP_MEMBERSHIP; update tableName=USER_GROUP_MEMBERSHIP; addNotNullConstraint columnName=MEMBERSHIP_TYPE, tableName=USER_GROUP_MEMBERSHIP','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('31296-persist-revoked-access-tokens','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:11:55',142,'EXECUTED','9:64ef94489d42a358e8304b0e245f0ed4','createTable tableName=REVOKED_TOKEN; addPrimaryKey constraintName=CONSTRAINT_RT, tableName=REVOKED_TOKEN','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('31725-index-persist-revoked-access-tokens','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:11:55',143,'EXECUTED','9:b994246ec2bf7c94da881e1d28782c7b','createIndex indexName=IDX_REV_TOKEN_ON_EXPIRE, tableName=REVOKED_TOKEN','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('26.0.0-idps-for-login','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:11:55',144,'EXECUTED','9:51f5fffadf986983d4bd59582c6c1604','addColumn tableName=IDENTITY_PROVIDER; createIndex indexName=IDX_IDP_REALM_ORG, tableName=IDENTITY_PROVIDER; createIndex indexName=IDX_IDP_FOR_LOGIN, tableName=IDENTITY_PROVIDER; customChange','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('26.0.0-32583-drop-redundant-index-on-client-session','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:11:55',145,'EXECUTED','9:24972d83bf27317a055d234187bb4af9','dropIndex indexName=IDX_US_SESS_ID_ON_CL_SESS, tableName=OFFLINE_CLIENT_SESSION','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('26.0.0.32582-remove-tables-user-session-user-session-note-and-client-session','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:11:55',146,'EXECUTED','9:febdc0f47f2ed241c59e60f58c3ceea5','dropTable tableName=CLIENT_SESSION_ROLE; dropTable tableName=CLIENT_SESSION_NOTE; dropTable tableName=CLIENT_SESSION_PROT_MAPPER; dropTable tableName=CLIENT_SESSION_AUTH_STATUS; dropTable tableName=CLIENT_USER_SESSION_NOTE; dropTable tableName=CLI...','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('26.0.0-33201-org-redirect-url','keycloak','META-INF/jpa-changelog-26.0.0.xml','2026-11-19 11:11:55',147,'EXECUTED','9:4d0e22b0ac68ebe9794fa9cb752ea660','addColumn tableName=ORG','',NULL,'4.29.1',NULL,NULL,'5086707793'),
('26.0.6-34013','keycloak','META-INF/jpa-changelog-26.0.6.xml','2026-11-19 11:11:55',148,'EXECUTED','9:e6b686a15759aef99a6d758a5c4c6a26','addColumn tableName=ADMIN_EVENT_ENTITY','',NULL,'4.29.1',NULL,NULL,'5086707793');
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
('568d1ac1-290e-4cea-9264-ed53ab1734d7','088cfad7-8b42-4603-abd4-05f9431df0b3',1),
('568d1ac1-290e-4cea-9264-ed53ab1734d7','2425771f-24fb-4888-8c9b-41374f2fc7e2',1),
('568d1ac1-290e-4cea-9264-ed53ab1734d7','36673e8c-218a-4183-a472-91f51b91e0b5',0),
('568d1ac1-290e-4cea-9264-ed53ab1734d7','4378646a-65b6-4d6e-9610-275846d59c94',1),
('568d1ac1-290e-4cea-9264-ed53ab1734d7','4d31ab37-2796-47af-a0d6-e199a749df82',0),
('568d1ac1-290e-4cea-9264-ed53ab1734d7','4dae732c-5a49-472b-833d-6e3cc74621da',1),
('568d1ac1-290e-4cea-9264-ed53ab1734d7','5f563e51-0520-4148-9d7f-b3c13b7663d7',1),
('568d1ac1-290e-4cea-9264-ed53ab1734d7','6b14e04c-be51-4921-9265-9ced9c8b99bb',1),
('568d1ac1-290e-4cea-9264-ed53ab1734d7','8aef20ae-a9bb-42be-b622-bf20cf5e685a',1),
('568d1ac1-290e-4cea-9264-ed53ab1734d7','b737b756-c2a2-4a29-b4dc-3d38119fdb4d',0),
('568d1ac1-290e-4cea-9264-ed53ab1734d7','c441922f-2fe7-4d5f-a80f-9cb4b83e41ef',0),
('568d1ac1-290e-4cea-9264-ed53ab1734d7','ccab2ea9-ca9d-49bd-bb6e-216f15188b6b',1),
('568d1ac1-290e-4cea-9264-ed53ab1734d7','cfdfa390-bc3b-4223-af6c-10a31ba06d31',0);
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
('111fce65-7ac6-4759-ac9e-1383f091d73e','9e75bc14-851b-49a8-b89f-003bc48b5ce6',1,'${role_impersonation}','impersonation','568d1ac1-290e-4cea-9264-ed53ab1734d7','9e75bc14-851b-49a8-b89f-003bc48b5ce6',NULL),
('146e6e5c-979b-4f97-b311-5d11ebf963f1','2ed44ea9-6804-4191-8ab4-9c294dac4113',1,'${role_manage-consent}','manage-consent','568d1ac1-290e-4cea-9264-ed53ab1734d7','2ed44ea9-6804-4191-8ab4-9c294dac4113',NULL),
('32e486ba-36c5-46db-8f17-2e809908c5ff','9e75bc14-851b-49a8-b89f-003bc48b5ce6',1,'${role_create-client}','create-client','568d1ac1-290e-4cea-9264-ed53ab1734d7','9e75bc14-851b-49a8-b89f-003bc48b5ce6',NULL),
('48ce6f8c-fa14-442e-85d1-66bd9d03f556','9e75bc14-851b-49a8-b89f-003bc48b5ce6',1,'${role_manage-authorization}','manage-authorization','568d1ac1-290e-4cea-9264-ed53ab1734d7','9e75bc14-851b-49a8-b89f-003bc48b5ce6',NULL),
('517b8b86-b4a2-4a0a-a9ea-d1c7967284b2','2ed44ea9-6804-4191-8ab4-9c294dac4113',1,'${role_view-profile}','view-profile','568d1ac1-290e-4cea-9264-ed53ab1734d7','2ed44ea9-6804-4191-8ab4-9c294dac4113',NULL),
('6332e793-c90a-4fcb-98d2-eb60ad823f96','568d1ac1-290e-4cea-9264-ed53ab1734d7',0,'${role_offline-access}','offline_access','568d1ac1-290e-4cea-9264-ed53ab1734d7',NULL,NULL),
('658be9ef-3545-4939-ab6c-7d7ebdbac0c5','9e75bc14-851b-49a8-b89f-003bc48b5ce6',1,'${role_manage-identity-providers}','manage-identity-providers','568d1ac1-290e-4cea-9264-ed53ab1734d7','9e75bc14-851b-49a8-b89f-003bc48b5ce6',NULL),
('694703c6-4d38-498c-8bed-2315d5274422','9e75bc14-851b-49a8-b89f-003bc48b5ce6',1,'${role_manage-realm}','manage-realm','568d1ac1-290e-4cea-9264-ed53ab1734d7','9e75bc14-851b-49a8-b89f-003bc48b5ce6',NULL),
('71361126-32c5-443e-92dc-cced747d5822','9e75bc14-851b-49a8-b89f-003bc48b5ce6',1,'${role_query-realms}','query-realms','568d1ac1-290e-4cea-9264-ed53ab1734d7','9e75bc14-851b-49a8-b89f-003bc48b5ce6',NULL),
('7b55e9d0-9b4e-4779-b5b7-3004db09a918','2ed44ea9-6804-4191-8ab4-9c294dac4113',1,'${role_manage-account-links}','manage-account-links','568d1ac1-290e-4cea-9264-ed53ab1734d7','2ed44ea9-6804-4191-8ab4-9c294dac4113',NULL),
('7d1589b8-3e1b-4534-ae29-41b36d0c8b10','9e75bc14-851b-49a8-b89f-003bc48b5ce6',1,'${role_manage-clients}','manage-clients','568d1ac1-290e-4cea-9264-ed53ab1734d7','9e75bc14-851b-49a8-b89f-003bc48b5ce6',NULL),
('7d180efb-9ec3-4cb3-ade5-14cb86d04c5a','2ed44ea9-6804-4191-8ab4-9c294dac4113',1,'${role_view-groups}','view-groups','568d1ac1-290e-4cea-9264-ed53ab1734d7','2ed44ea9-6804-4191-8ab4-9c294dac4113',NULL),
('7d3542b5-d1c0-4af7-b811-12c105c2bdef','9e75bc14-851b-49a8-b89f-003bc48b5ce6',1,'${role_manage-users}','manage-users','568d1ac1-290e-4cea-9264-ed53ab1734d7','9e75bc14-851b-49a8-b89f-003bc48b5ce6',NULL),
('7de16d6d-2fae-47bd-8cc2-933347d21e5f','568d1ac1-290e-4cea-9264-ed53ab1734d7',0,'${role_admin}','admin','568d1ac1-290e-4cea-9264-ed53ab1734d7',NULL,NULL),
('7fa8cbba-e495-4811-9769-9b22ac06f893','9e75bc14-851b-49a8-b89f-003bc48b5ce6',1,'${role_query-groups}','query-groups','568d1ac1-290e-4cea-9264-ed53ab1734d7','9e75bc14-851b-49a8-b89f-003bc48b5ce6',NULL),
('8ff0dc03-7998-4b55-a3f3-8d36a16422e9','568d1ac1-290e-4cea-9264-ed53ab1734d7',0,'${role_uma_authorization}','uma_authorization','568d1ac1-290e-4cea-9264-ed53ab1734d7',NULL,NULL),
('90b4c220-309e-48f1-972e-cff7d4dd0fad','2ed44ea9-6804-4191-8ab4-9c294dac4113',1,'${role_manage-account}','manage-account','568d1ac1-290e-4cea-9264-ed53ab1734d7','2ed44ea9-6804-4191-8ab4-9c294dac4113',NULL),
('937e0ef1-eaa6-49e3-905c-88585b89c58d','76fc8cf6-327f-4942-8560-6573b51243fa',1,'${role_read-token}','read-token','568d1ac1-290e-4cea-9264-ed53ab1734d7','76fc8cf6-327f-4942-8560-6573b51243fa',NULL),
('94dba7b4-991e-4653-b0c9-913148af047d','2ed44ea9-6804-4191-8ab4-9c294dac4113',1,'${role_view-consent}','view-consent','568d1ac1-290e-4cea-9264-ed53ab1734d7','2ed44ea9-6804-4191-8ab4-9c294dac4113',NULL),
('a23bb253-216f-40d3-8c45-3604f25f8eec','9e75bc14-851b-49a8-b89f-003bc48b5ce6',1,'${role_query-clients}','query-clients','568d1ac1-290e-4cea-9264-ed53ab1734d7','9e75bc14-851b-49a8-b89f-003bc48b5ce6',NULL),
('a44ec10d-01ef-4073-9505-b63c07c5dad8','9e75bc14-851b-49a8-b89f-003bc48b5ce6',1,'${role_view-authorization}','view-authorization','568d1ac1-290e-4cea-9264-ed53ab1734d7','9e75bc14-851b-49a8-b89f-003bc48b5ce6',NULL),
('b90ad4cb-908e-4f51-a669-043f33a59aa0','9e75bc14-851b-49a8-b89f-003bc48b5ce6',1,'${role_manage-events}','manage-events','568d1ac1-290e-4cea-9264-ed53ab1734d7','9e75bc14-851b-49a8-b89f-003bc48b5ce6',NULL),
('cb5dfa70-134f-42a0-a97e-8f17f4a7b269','2ed44ea9-6804-4191-8ab4-9c294dac4113',1,'${role_delete-account}','delete-account','568d1ac1-290e-4cea-9264-ed53ab1734d7','2ed44ea9-6804-4191-8ab4-9c294dac4113',NULL),
('cc5fa044-0b8c-4824-a7db-f7fec6ac22af','9e75bc14-851b-49a8-b89f-003bc48b5ce6',1,'${role_view-clients}','view-clients','568d1ac1-290e-4cea-9264-ed53ab1734d7','9e75bc14-851b-49a8-b89f-003bc48b5ce6',NULL),
('e031f36c-dadd-4a6c-a7de-b3867b79696f','9e75bc14-851b-49a8-b89f-003bc48b5ce6',1,'${role_view-identity-providers}','view-identity-providers','568d1ac1-290e-4cea-9264-ed53ab1734d7','9e75bc14-851b-49a8-b89f-003bc48b5ce6',NULL),
('e2cd4454-1b83-4940-8e47-387043fd771f','9e75bc14-851b-49a8-b89f-003bc48b5ce6',1,'${role_view-realm}','view-realm','568d1ac1-290e-4cea-9264-ed53ab1734d7','9e75bc14-851b-49a8-b89f-003bc48b5ce6',NULL),
('e3de6238-cd0a-4221-b6c6-5d0234ee80b9','9e75bc14-851b-49a8-b89f-003bc48b5ce6',1,'${role_view-events}','view-events','568d1ac1-290e-4cea-9264-ed53ab1734d7','9e75bc14-851b-49a8-b89f-003bc48b5ce6',NULL),
('e958b276-de75-403a-bd69-dec593355357','568d1ac1-290e-4cea-9264-ed53ab1734d7',0,'${role_default-roles}','default-roles-master','568d1ac1-290e-4cea-9264-ed53ab1734d7',NULL,NULL),
('eca64893-9639-43b5-bc18-121531b15d3f','9e75bc14-851b-49a8-b89f-003bc48b5ce6',1,'${role_view-users}','view-users','568d1ac1-290e-4cea-9264-ed53ab1734d7','9e75bc14-851b-49a8-b89f-003bc48b5ce6',NULL),
('ed5eee4d-ce9b-4e07-a0b7-83893b042a6d','9e75bc14-851b-49a8-b89f-003bc48b5ce6',1,'${role_query-users}','query-users','568d1ac1-290e-4cea-9264-ed53ab1734d7','9e75bc14-851b-49a8-b89f-003bc48b5ce6',NULL),
('f601034f-0527-48ac-a8e2-766969547b51','568d1ac1-290e-4cea-9264-ed53ab1734d7',0,'${role_create-realm}','create-realm','568d1ac1-290e-4cea-9264-ed53ab1734d7',NULL,NULL),
('f96a3424-afbf-4aee-a4ae-6e31bcf0921c','2ed44ea9-6804-4191-8ab4-9c294dac4113',1,'${role_view-applications}','view-applications','568d1ac1-290e-4cea-9264-ed53ab1734d7','2ed44ea9-6804-4191-8ab4-9c294dac4113',NULL);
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
('ntaot','26.0.8',1795086716);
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
('12e69f49-baa8-48c8-9766-2e5435a3576f','picture','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4378646a-65b6-4d6e-9610-275846d59c94'),
('2685057d-5c6c-434b-afea-a1c1614b2c82','middle name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4378646a-65b6-4d6e-9610-275846d59c94'),
('300ef6bc-7ee1-49d4-b899-a5e2635da718','groups','openid-connect','oidc-usermodel-realm-role-mapper',NULL,'cfdfa390-bc3b-4223-af6c-10a31ba06d31'),
('31dd1f10-c323-4010-9c2d-99035e9d6317','audience resolve','openid-connect','oidc-audience-resolve-mapper',NULL,'2425771f-24fb-4888-8c9b-41374f2fc7e2'),
('35342b65-51f3-4909-ab54-c261e0fad867','acr loa level','openid-connect','oidc-acr-mapper',NULL,'4dae732c-5a49-472b-833d-6e3cc74621da'),
('35fc94d8-8a46-442c-addb-7230f000dd45','zoneinfo','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4378646a-65b6-4d6e-9610-275846d59c94'),
('38075cbd-6bf8-4c18-b122-f10e6de5f14d','audience resolve','openid-connect','oidc-audience-resolve-mapper','bd749850-4a59-4000-96af-1259069ce21a',NULL),
('401bce1c-aeb2-470e-aa14-5f0ec74fd197','given name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4378646a-65b6-4d6e-9610-275846d59c94'),
('42f17361-b004-4ffe-aa8f-909213915ddd','locale','openid-connect','oidc-usermodel-attribute-mapper','afdafa1f-4771-45c8-8a1d-06fdae1b0fae',NULL),
('46f9c0b4-4a62-4fe8-bac9-a6fce2196e59','allowed web origins','openid-connect','oidc-allowed-origins-mapper',NULL,'8aef20ae-a9bb-42be-b622-bf20cf5e685a'),
('4a53c409-4aa1-4ac5-808d-6eaf513885f5','realm roles','openid-connect','oidc-usermodel-realm-role-mapper',NULL,'2425771f-24fb-4888-8c9b-41374f2fc7e2'),
('5b567096-e24d-4c2d-a1b6-a7c81f57936d','website','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4378646a-65b6-4d6e-9610-275846d59c94'),
('67e1dcea-73d5-47e1-b716-787db11cfbb4','phone number','openid-connect','oidc-usermodel-attribute-mapper',NULL,'c441922f-2fe7-4d5f-a80f-9cb4b83e41ef'),
('6f337bae-892d-435c-9c75-635d3b1e749d','email verified','openid-connect','oidc-usermodel-property-mapper',NULL,'ccab2ea9-ca9d-49bd-bb6e-216f15188b6b'),
('71a9eed5-eecb-4445-af02-6452b6491428','birthdate','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4378646a-65b6-4d6e-9610-275846d59c94'),
('7cf526a2-304a-43a5-8d2d-6719373ade03','updated at','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4378646a-65b6-4d6e-9610-275846d59c94'),
('7dd57824-c4bf-4bf9-a5ae-b38dc4d6560b','sub','openid-connect','oidc-sub-mapper',NULL,'088cfad7-8b42-4603-abd4-05f9431df0b3'),
('7e5e511f-81cd-42fb-aede-1663b493f1a8','phone number verified','openid-connect','oidc-usermodel-attribute-mapper',NULL,'c441922f-2fe7-4d5f-a80f-9cb4b83e41ef'),
('7f228f96-334d-460b-a860-3ee3284d1ede','full name','openid-connect','oidc-full-name-mapper',NULL,'4378646a-65b6-4d6e-9610-275846d59c94'),
('81ec58aa-f35a-422d-840b-c5497869c868','nickname','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4378646a-65b6-4d6e-9610-275846d59c94'),
('888ef8cd-f430-4bb1-b043-cbd1948d640a','username','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4378646a-65b6-4d6e-9610-275846d59c94'),
('8d6e4ef7-97c6-4ae5-a9a8-e35b86fc9067','auth_time','openid-connect','oidc-usersessionmodel-note-mapper',NULL,'088cfad7-8b42-4603-abd4-05f9431df0b3'),
('91f514e6-4499-4cad-936a-5968e3818bdd','role list','saml','saml-role-list-mapper',NULL,'6b14e04c-be51-4921-9265-9ced9c8b99bb'),
('9db0517c-52f3-4f06-bc9c-8ff63bcbea18','family name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4378646a-65b6-4d6e-9610-275846d59c94'),
('ab57661a-4695-4942-ba2a-63946d478cf2','organization','saml','saml-organization-membership-mapper',NULL,'5f563e51-0520-4148-9d7f-b3c13b7663d7'),
('c3cc3954-95dd-45d3-b6c6-c214ffd67a11','upn','openid-connect','oidc-usermodel-attribute-mapper',NULL,'cfdfa390-bc3b-4223-af6c-10a31ba06d31'),
('c830fc34-69da-41fc-862b-bfbb10205cc8','address','openid-connect','oidc-address-mapper',NULL,'36673e8c-218a-4183-a472-91f51b91e0b5'),
('cbcf1aed-fbd0-4d66-964a-858f30c89f70','profile','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4378646a-65b6-4d6e-9610-275846d59c94'),
('ce8186c0-4aff-4c03-8a98-51475b37d5fe','locale','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4378646a-65b6-4d6e-9610-275846d59c94'),
('d9dbcdc6-d17f-47c7-b5cb-8c21e5d3b8ef','gender','openid-connect','oidc-usermodel-attribute-mapper',NULL,'4378646a-65b6-4d6e-9610-275846d59c94'),
('e76243e4-7eca-4a92-a2b6-6ca1218a97ba','email','openid-connect','oidc-usermodel-attribute-mapper',NULL,'ccab2ea9-ca9d-49bd-bb6e-216f15188b6b'),
('e898e3e1-0320-443c-831c-bb986ab4f910','organization','openid-connect','oidc-organization-membership-mapper',NULL,'b737b756-c2a2-4a29-b4dc-3d38119fdb4d'),
('f5d5dfea-97b3-45ce-a5e3-a6aee2647579','client roles','openid-connect','oidc-usermodel-client-role-mapper',NULL,'2425771f-24fb-4888-8c9b-41374f2fc7e2');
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
('12e69f49-baa8-48c8-9766-2e5435a3576f','true','access.token.claim'),
('12e69f49-baa8-48c8-9766-2e5435a3576f','picture','claim.name'),
('12e69f49-baa8-48c8-9766-2e5435a3576f','true','id.token.claim'),
('12e69f49-baa8-48c8-9766-2e5435a3576f','true','introspection.token.claim'),
('12e69f49-baa8-48c8-9766-2e5435a3576f','String','jsonType.label'),
('12e69f49-baa8-48c8-9766-2e5435a3576f','picture','user.attribute'),
('12e69f49-baa8-48c8-9766-2e5435a3576f','true','userinfo.token.claim'),
('2685057d-5c6c-434b-afea-a1c1614b2c82','true','access.token.claim'),
('2685057d-5c6c-434b-afea-a1c1614b2c82','middle_name','claim.name'),
('2685057d-5c6c-434b-afea-a1c1614b2c82','true','id.token.claim'),
('2685057d-5c6c-434b-afea-a1c1614b2c82','true','introspection.token.claim'),
('2685057d-5c6c-434b-afea-a1c1614b2c82','String','jsonType.label'),
('2685057d-5c6c-434b-afea-a1c1614b2c82','middleName','user.attribute'),
('2685057d-5c6c-434b-afea-a1c1614b2c82','true','userinfo.token.claim'),
('300ef6bc-7ee1-49d4-b899-a5e2635da718','true','access.token.claim'),
('300ef6bc-7ee1-49d4-b899-a5e2635da718','groups','claim.name'),
('300ef6bc-7ee1-49d4-b899-a5e2635da718','true','id.token.claim'),
('300ef6bc-7ee1-49d4-b899-a5e2635da718','true','introspection.token.claim'),
('300ef6bc-7ee1-49d4-b899-a5e2635da718','String','jsonType.label'),
('300ef6bc-7ee1-49d4-b899-a5e2635da718','true','multivalued'),
('300ef6bc-7ee1-49d4-b899-a5e2635da718','foo','user.attribute'),
('31dd1f10-c323-4010-9c2d-99035e9d6317','true','access.token.claim'),
('31dd1f10-c323-4010-9c2d-99035e9d6317','true','introspection.token.claim'),
('35342b65-51f3-4909-ab54-c261e0fad867','true','access.token.claim'),
('35342b65-51f3-4909-ab54-c261e0fad867','true','id.token.claim'),
('35342b65-51f3-4909-ab54-c261e0fad867','true','introspection.token.claim'),
('35fc94d8-8a46-442c-addb-7230f000dd45','true','access.token.claim'),
('35fc94d8-8a46-442c-addb-7230f000dd45','zoneinfo','claim.name'),
('35fc94d8-8a46-442c-addb-7230f000dd45','true','id.token.claim'),
('35fc94d8-8a46-442c-addb-7230f000dd45','true','introspection.token.claim'),
('35fc94d8-8a46-442c-addb-7230f000dd45','String','jsonType.label'),
('35fc94d8-8a46-442c-addb-7230f000dd45','zoneinfo','user.attribute'),
('35fc94d8-8a46-442c-addb-7230f000dd45','true','userinfo.token.claim'),
('401bce1c-aeb2-470e-aa14-5f0ec74fd197','true','access.token.claim'),
('401bce1c-aeb2-470e-aa14-5f0ec74fd197','given_name','claim.name'),
('401bce1c-aeb2-470e-aa14-5f0ec74fd197','true','id.token.claim'),
('401bce1c-aeb2-470e-aa14-5f0ec74fd197','true','introspection.token.claim'),
('401bce1c-aeb2-470e-aa14-5f0ec74fd197','String','jsonType.label'),
('401bce1c-aeb2-470e-aa14-5f0ec74fd197','firstName','user.attribute'),
('401bce1c-aeb2-470e-aa14-5f0ec74fd197','true','userinfo.token.claim'),
('42f17361-b004-4ffe-aa8f-909213915ddd','true','access.token.claim'),
('42f17361-b004-4ffe-aa8f-909213915ddd','locale','claim.name'),
('42f17361-b004-4ffe-aa8f-909213915ddd','true','id.token.claim'),
('42f17361-b004-4ffe-aa8f-909213915ddd','true','introspection.token.claim'),
('42f17361-b004-4ffe-aa8f-909213915ddd','String','jsonType.label'),
('42f17361-b004-4ffe-aa8f-909213915ddd','locale','user.attribute'),
('42f17361-b004-4ffe-aa8f-909213915ddd','true','userinfo.token.claim'),
('46f9c0b4-4a62-4fe8-bac9-a6fce2196e59','true','access.token.claim'),
('46f9c0b4-4a62-4fe8-bac9-a6fce2196e59','true','introspection.token.claim'),
('4a53c409-4aa1-4ac5-808d-6eaf513885f5','true','access.token.claim'),
('4a53c409-4aa1-4ac5-808d-6eaf513885f5','realm_access.roles','claim.name'),
('4a53c409-4aa1-4ac5-808d-6eaf513885f5','true','introspection.token.claim'),
('4a53c409-4aa1-4ac5-808d-6eaf513885f5','String','jsonType.label'),
('4a53c409-4aa1-4ac5-808d-6eaf513885f5','true','multivalued'),
('4a53c409-4aa1-4ac5-808d-6eaf513885f5','foo','user.attribute'),
('5b567096-e24d-4c2d-a1b6-a7c81f57936d','true','access.token.claim'),
('5b567096-e24d-4c2d-a1b6-a7c81f57936d','website','claim.name'),
('5b567096-e24d-4c2d-a1b6-a7c81f57936d','true','id.token.claim'),
('5b567096-e24d-4c2d-a1b6-a7c81f57936d','true','introspection.token.claim'),
('5b567096-e24d-4c2d-a1b6-a7c81f57936d','String','jsonType.label'),
('5b567096-e24d-4c2d-a1b6-a7c81f57936d','website','user.attribute'),
('5b567096-e24d-4c2d-a1b6-a7c81f57936d','true','userinfo.token.claim'),
('67e1dcea-73d5-47e1-b716-787db11cfbb4','true','access.token.claim'),
('67e1dcea-73d5-47e1-b716-787db11cfbb4','phone_number','claim.name'),
('67e1dcea-73d5-47e1-b716-787db11cfbb4','true','id.token.claim'),
('67e1dcea-73d5-47e1-b716-787db11cfbb4','true','introspection.token.claim'),
('67e1dcea-73d5-47e1-b716-787db11cfbb4','String','jsonType.label'),
('67e1dcea-73d5-47e1-b716-787db11cfbb4','phoneNumber','user.attribute'),
('67e1dcea-73d5-47e1-b716-787db11cfbb4','true','userinfo.token.claim'),
('6f337bae-892d-435c-9c75-635d3b1e749d','true','access.token.claim'),
('6f337bae-892d-435c-9c75-635d3b1e749d','email_verified','claim.name'),
('6f337bae-892d-435c-9c75-635d3b1e749d','true','id.token.claim'),
('6f337bae-892d-435c-9c75-635d3b1e749d','true','introspection.token.claim'),
('6f337bae-892d-435c-9c75-635d3b1e749d','boolean','jsonType.label'),
('6f337bae-892d-435c-9c75-635d3b1e749d','emailVerified','user.attribute'),
('6f337bae-892d-435c-9c75-635d3b1e749d','true','userinfo.token.claim'),
('71a9eed5-eecb-4445-af02-6452b6491428','true','access.token.claim'),
('71a9eed5-eecb-4445-af02-6452b6491428','birthdate','claim.name'),
('71a9eed5-eecb-4445-af02-6452b6491428','true','id.token.claim'),
('71a9eed5-eecb-4445-af02-6452b6491428','true','introspection.token.claim'),
('71a9eed5-eecb-4445-af02-6452b6491428','String','jsonType.label'),
('71a9eed5-eecb-4445-af02-6452b6491428','birthdate','user.attribute'),
('71a9eed5-eecb-4445-af02-6452b6491428','true','userinfo.token.claim'),
('7cf526a2-304a-43a5-8d2d-6719373ade03','true','access.token.claim'),
('7cf526a2-304a-43a5-8d2d-6719373ade03','updated_at','claim.name'),
('7cf526a2-304a-43a5-8d2d-6719373ade03','true','id.token.claim'),
('7cf526a2-304a-43a5-8d2d-6719373ade03','true','introspection.token.claim'),
('7cf526a2-304a-43a5-8d2d-6719373ade03','long','jsonType.label'),
('7cf526a2-304a-43a5-8d2d-6719373ade03','updatedAt','user.attribute'),
('7cf526a2-304a-43a5-8d2d-6719373ade03','true','userinfo.token.claim'),
('7dd57824-c4bf-4bf9-a5ae-b38dc4d6560b','true','access.token.claim'),
('7dd57824-c4bf-4bf9-a5ae-b38dc4d6560b','true','introspection.token.claim'),
('7e5e511f-81cd-42fb-aede-1663b493f1a8','true','access.token.claim'),
('7e5e511f-81cd-42fb-aede-1663b493f1a8','phone_number_verified','claim.name'),
('7e5e511f-81cd-42fb-aede-1663b493f1a8','true','id.token.claim'),
('7e5e511f-81cd-42fb-aede-1663b493f1a8','true','introspection.token.claim'),
('7e5e511f-81cd-42fb-aede-1663b493f1a8','boolean','jsonType.label'),
('7e5e511f-81cd-42fb-aede-1663b493f1a8','phoneNumberVerified','user.attribute'),
('7e5e511f-81cd-42fb-aede-1663b493f1a8','true','userinfo.token.claim'),
('7f228f96-334d-460b-a860-3ee3284d1ede','true','access.token.claim'),
('7f228f96-334d-460b-a860-3ee3284d1ede','true','id.token.claim'),
('7f228f96-334d-460b-a860-3ee3284d1ede','true','introspection.token.claim'),
('7f228f96-334d-460b-a860-3ee3284d1ede','true','userinfo.token.claim'),
('81ec58aa-f35a-422d-840b-c5497869c868','true','access.token.claim'),
('81ec58aa-f35a-422d-840b-c5497869c868','nickname','claim.name'),
('81ec58aa-f35a-422d-840b-c5497869c868','true','id.token.claim'),
('81ec58aa-f35a-422d-840b-c5497869c868','true','introspection.token.claim'),
('81ec58aa-f35a-422d-840b-c5497869c868','String','jsonType.label'),
('81ec58aa-f35a-422d-840b-c5497869c868','nickname','user.attribute'),
('81ec58aa-f35a-422d-840b-c5497869c868','true','userinfo.token.claim'),
('888ef8cd-f430-4bb1-b043-cbd1948d640a','true','access.token.claim'),
('888ef8cd-f430-4bb1-b043-cbd1948d640a','preferred_username','claim.name'),
('888ef8cd-f430-4bb1-b043-cbd1948d640a','true','id.token.claim'),
('888ef8cd-f430-4bb1-b043-cbd1948d640a','true','introspection.token.claim'),
('888ef8cd-f430-4bb1-b043-cbd1948d640a','String','jsonType.label'),
('888ef8cd-f430-4bb1-b043-cbd1948d640a','username','user.attribute'),
('888ef8cd-f430-4bb1-b043-cbd1948d640a','true','userinfo.token.claim'),
('8d6e4ef7-97c6-4ae5-a9a8-e35b86fc9067','true','access.token.claim'),
('8d6e4ef7-97c6-4ae5-a9a8-e35b86fc9067','auth_time','claim.name'),
('8d6e4ef7-97c6-4ae5-a9a8-e35b86fc9067','true','id.token.claim'),
('8d6e4ef7-97c6-4ae5-a9a8-e35b86fc9067','true','introspection.token.claim'),
('8d6e4ef7-97c6-4ae5-a9a8-e35b86fc9067','long','jsonType.label'),
('8d6e4ef7-97c6-4ae5-a9a8-e35b86fc9067','AUTH_TIME','user.session.note'),
('91f514e6-4499-4cad-936a-5968e3818bdd','Role','attribute.name'),
('91f514e6-4499-4cad-936a-5968e3818bdd','Basic','attribute.nameformat'),
('91f514e6-4499-4cad-936a-5968e3818bdd','false','single'),
('9db0517c-52f3-4f06-bc9c-8ff63bcbea18','true','access.token.claim'),
('9db0517c-52f3-4f06-bc9c-8ff63bcbea18','family_name','claim.name'),
('9db0517c-52f3-4f06-bc9c-8ff63bcbea18','true','id.token.claim'),
('9db0517c-52f3-4f06-bc9c-8ff63bcbea18','true','introspection.token.claim'),
('9db0517c-52f3-4f06-bc9c-8ff63bcbea18','String','jsonType.label'),
('9db0517c-52f3-4f06-bc9c-8ff63bcbea18','lastName','user.attribute'),
('9db0517c-52f3-4f06-bc9c-8ff63bcbea18','true','userinfo.token.claim'),
('c3cc3954-95dd-45d3-b6c6-c214ffd67a11','true','access.token.claim'),
('c3cc3954-95dd-45d3-b6c6-c214ffd67a11','upn','claim.name'),
('c3cc3954-95dd-45d3-b6c6-c214ffd67a11','true','id.token.claim'),
('c3cc3954-95dd-45d3-b6c6-c214ffd67a11','true','introspection.token.claim'),
('c3cc3954-95dd-45d3-b6c6-c214ffd67a11','String','jsonType.label'),
('c3cc3954-95dd-45d3-b6c6-c214ffd67a11','username','user.attribute'),
('c3cc3954-95dd-45d3-b6c6-c214ffd67a11','true','userinfo.token.claim'),
('c830fc34-69da-41fc-862b-bfbb10205cc8','true','access.token.claim'),
('c830fc34-69da-41fc-862b-bfbb10205cc8','true','id.token.claim'),
('c830fc34-69da-41fc-862b-bfbb10205cc8','true','introspection.token.claim'),
('c830fc34-69da-41fc-862b-bfbb10205cc8','country','user.attribute.country'),
('c830fc34-69da-41fc-862b-bfbb10205cc8','formatted','user.attribute.formatted'),
('c830fc34-69da-41fc-862b-bfbb10205cc8','locality','user.attribute.locality'),
('c830fc34-69da-41fc-862b-bfbb10205cc8','postal_code','user.attribute.postal_code'),
('c830fc34-69da-41fc-862b-bfbb10205cc8','region','user.attribute.region'),
('c830fc34-69da-41fc-862b-bfbb10205cc8','street','user.attribute.street'),
('c830fc34-69da-41fc-862b-bfbb10205cc8','true','userinfo.token.claim'),
('cbcf1aed-fbd0-4d66-964a-858f30c89f70','true','access.token.claim'),
('cbcf1aed-fbd0-4d66-964a-858f30c89f70','profile','claim.name'),
('cbcf1aed-fbd0-4d66-964a-858f30c89f70','true','id.token.claim'),
('cbcf1aed-fbd0-4d66-964a-858f30c89f70','true','introspection.token.claim'),
('cbcf1aed-fbd0-4d66-964a-858f30c89f70','String','jsonType.label'),
('cbcf1aed-fbd0-4d66-964a-858f30c89f70','profile','user.attribute'),
('cbcf1aed-fbd0-4d66-964a-858f30c89f70','true','userinfo.token.claim'),
('ce8186c0-4aff-4c03-8a98-51475b37d5fe','true','access.token.claim'),
('ce8186c0-4aff-4c03-8a98-51475b37d5fe','locale','claim.name'),
('ce8186c0-4aff-4c03-8a98-51475b37d5fe','true','id.token.claim'),
('ce8186c0-4aff-4c03-8a98-51475b37d5fe','true','introspection.token.claim'),
('ce8186c0-4aff-4c03-8a98-51475b37d5fe','String','jsonType.label'),
('ce8186c0-4aff-4c03-8a98-51475b37d5fe','locale','user.attribute'),
('ce8186c0-4aff-4c03-8a98-51475b37d5fe','true','userinfo.token.claim'),
('d9dbcdc6-d17f-47c7-b5cb-8c21e5d3b8ef','true','access.token.claim'),
('d9dbcdc6-d17f-47c7-b5cb-8c21e5d3b8ef','gender','claim.name'),
('d9dbcdc6-d17f-47c7-b5cb-8c21e5d3b8ef','true','id.token.claim'),
('d9dbcdc6-d17f-47c7-b5cb-8c21e5d3b8ef','true','introspection.token.claim'),
('d9dbcdc6-d17f-47c7-b5cb-8c21e5d3b8ef','String','jsonType.label'),
('d9dbcdc6-d17f-47c7-b5cb-8c21e5d3b8ef','gender','user.attribute'),
('d9dbcdc6-d17f-47c7-b5cb-8c21e5d3b8ef','true','userinfo.token.claim'),
('e76243e4-7eca-4a92-a2b6-6ca1218a97ba','true','access.token.claim'),
('e76243e4-7eca-4a92-a2b6-6ca1218a97ba','email','claim.name'),
('e76243e4-7eca-4a92-a2b6-6ca1218a97ba','true','id.token.claim'),
('e76243e4-7eca-4a92-a2b6-6ca1218a97ba','true','introspection.token.claim'),
('e76243e4-7eca-4a92-a2b6-6ca1218a97ba','String','jsonType.label'),
('e76243e4-7eca-4a92-a2b6-6ca1218a97ba','email','user.attribute'),
('e76243e4-7eca-4a92-a2b6-6ca1218a97ba','true','userinfo.token.claim'),
('e898e3e1-0320-443c-831c-bb986ab4f910','true','access.token.claim'),
('e898e3e1-0320-443c-831c-bb986ab4f910','organization','claim.name'),
('e898e3e1-0320-443c-831c-bb986ab4f910','true','id.token.claim'),
('e898e3e1-0320-443c-831c-bb986ab4f910','true','introspection.token.claim'),
('e898e3e1-0320-443c-831c-bb986ab4f910','String','jsonType.label'),
('e898e3e1-0320-443c-831c-bb986ab4f910','true','multivalued'),
('f5d5dfea-97b3-45ce-a5e3-a6aee2647579','true','access.token.claim'),
('f5d5dfea-97b3-45ce-a5e3-a6aee2647579','resource_access.${client_id}.roles','claim.name'),
('f5d5dfea-97b3-45ce-a5e3-a6aee2647579','true','introspection.token.claim'),
('f5d5dfea-97b3-45ce-a5e3-a6aee2647579','String','jsonType.label'),
('f5d5dfea-97b3-45ce-a5e3-a6aee2647579','true','multivalued'),
('f5d5dfea-97b3-45ce-a5e3-a6aee2647579','foo','user.attribute');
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
('568d1ac1-290e-4cea-9264-ed53ab1734d7',60,300,60,NULL,NULL,NULL,1,0,0,NULL,'master',0,NULL,0,0,0,0,'EXTERNAL',1800,36000,0,0,'9e75bc14-851b-49a8-b89f-003bc48b5ce6',1800,0,NULL,0,0,0,0,0,1,30,6,'HmacSHA1','totp','a541c8c7-1de8-4a7b-bf49-eb8d0dc7e445','c8c994ae-0704-4387-9174-eaf87a12d6ae','5dc21375-4c9b-4c9d-a5cb-4ee53ea8e72d','e9cb3cca-e50b-42e2-be9f-f57a1600658d','253e4a6c-d982-44b9-bf7c-3bf3cca3a593',2592000,0,900,1,0,'2f4289f5-50f4-41a4-ab28-e4ab58fc74a8',0,0,0,0,'e958b276-de75-403a-bd69-dec593355357');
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
('_browser_header.contentSecurityPolicy','568d1ac1-290e-4cea-9264-ed53ab1734d7','frame-src \'self\'; frame-ancestors \'self\'; object-src \'none\';'),
('_browser_header.contentSecurityPolicyReportOnly','568d1ac1-290e-4cea-9264-ed53ab1734d7',''),
('_browser_header.referrerPolicy','568d1ac1-290e-4cea-9264-ed53ab1734d7','no-referrer'),
('_browser_header.strictTransportSecurity','568d1ac1-290e-4cea-9264-ed53ab1734d7','max-age=31536000; includeSubDomains'),
('_browser_header.xContentTypeOptions','568d1ac1-290e-4cea-9264-ed53ab1734d7','nosniff'),
('_browser_header.xFrameOptions','568d1ac1-290e-4cea-9264-ed53ab1734d7','SAMEORIGIN'),
('_browser_header.xRobotsTag','568d1ac1-290e-4cea-9264-ed53ab1734d7','none'),
('_browser_header.xXSSProtection','568d1ac1-290e-4cea-9264-ed53ab1734d7','1; mode=block'),
('bruteForceProtected','568d1ac1-290e-4cea-9264-ed53ab1734d7','false'),
('bruteForceStrategy','568d1ac1-290e-4cea-9264-ed53ab1734d7','MULTIPLE'),
('defaultSignatureAlgorithm','568d1ac1-290e-4cea-9264-ed53ab1734d7','RS256'),
('displayName','568d1ac1-290e-4cea-9264-ed53ab1734d7','Keycloak'),
('displayNameHtml','568d1ac1-290e-4cea-9264-ed53ab1734d7','<div class=\"kc-logo-text\"><span>Keycloak</span></div>'),
('failureFactor','568d1ac1-290e-4cea-9264-ed53ab1734d7','30'),
('firstBrokerLoginFlowId','568d1ac1-290e-4cea-9264-ed53ab1734d7','2fc2cd05-3774-4f2b-bfb8-4e6ae2b8e777'),
('maxDeltaTimeSeconds','568d1ac1-290e-4cea-9264-ed53ab1734d7','43200'),
('maxFailureWaitSeconds','568d1ac1-290e-4cea-9264-ed53ab1734d7','900'),
('maxTemporaryLockouts','568d1ac1-290e-4cea-9264-ed53ab1734d7','0'),
('minimumQuickLoginWaitSeconds','568d1ac1-290e-4cea-9264-ed53ab1734d7','60'),
('offlineSessionMaxLifespan','568d1ac1-290e-4cea-9264-ed53ab1734d7','5184000'),
('offlineSessionMaxLifespanEnabled','568d1ac1-290e-4cea-9264-ed53ab1734d7','false'),
('permanentLockout','568d1ac1-290e-4cea-9264-ed53ab1734d7','false'),
('quickLoginCheckMilliSeconds','568d1ac1-290e-4cea-9264-ed53ab1734d7','1000'),
('realmReusableOtpCode','568d1ac1-290e-4cea-9264-ed53ab1734d7','false'),
('waitIncrementSeconds','568d1ac1-290e-4cea-9264-ed53ab1734d7','60');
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
('568d1ac1-290e-4cea-9264-ed53ab1734d7','jboss-logging');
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
('password','password',1,1,'568d1ac1-290e-4cea-9264-ed53ab1734d7');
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
('2ed44ea9-6804-4191-8ab4-9c294dac4113','/realms/master/account/*'),
('afdafa1f-4771-45c8-8a1d-06fdae1b0fae','/admin/master/console/*'),
('bd749850-4a59-4000-96af-1259069ce21a','/realms/master/account/*');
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
('120f6298-3d96-488a-862c-a160f1cc0a63','VERIFY_EMAIL','Verify Email','568d1ac1-290e-4cea-9264-ed53ab1734d7',1,0,'VERIFY_EMAIL',50),
('140f6067-cf62-4020-b38b-23ca6d92d94f','webauthn-register-passwordless','Webauthn Register Passwordless','568d1ac1-290e-4cea-9264-ed53ab1734d7',1,0,'webauthn-register-passwordless',80),
('31d5e5f0-f74a-4e86-9ca2-71aa56d30262','webauthn-register','Webauthn Register','568d1ac1-290e-4cea-9264-ed53ab1734d7',1,0,'webauthn-register',70),
('4ec4fff7-fe98-4f54-9251-b988589e2761','update_user_locale','Update User Locale','568d1ac1-290e-4cea-9264-ed53ab1734d7',1,0,'update_user_locale',1000),
('57c4b78b-2bd7-4778-a76d-71d02a5328f8','UPDATE_PROFILE','Update Profile','568d1ac1-290e-4cea-9264-ed53ab1734d7',1,0,'UPDATE_PROFILE',40),
('5e084b78-dfa7-4ad4-baa1-b66a48eb480c','delete_account','Delete Account','568d1ac1-290e-4cea-9264-ed53ab1734d7',0,0,'delete_account',60),
('5fd4157f-2690-477b-b552-0d955fc59c7a','UPDATE_PASSWORD','Update Password','568d1ac1-290e-4cea-9264-ed53ab1734d7',1,0,'UPDATE_PASSWORD',30),
('74660452-a45a-43c3-b432-4645eda3eaec','VERIFY_PROFILE','Verify Profile','568d1ac1-290e-4cea-9264-ed53ab1734d7',1,0,'VERIFY_PROFILE',90),
('8f7b9923-0799-4a6b-8793-c6286112120e','CONFIGURE_TOTP','Configure OTP','568d1ac1-290e-4cea-9264-ed53ab1734d7',1,0,'CONFIGURE_TOTP',10),
('a799e759-58eb-44a6-9033-df98f09236ea','TERMS_AND_CONDITIONS','Terms and Conditions','568d1ac1-290e-4cea-9264-ed53ab1734d7',0,0,'TERMS_AND_CONDITIONS',20),
('ffd5080a-a909-4442-b3db-21cdbe33912c','delete_credential','Delete Credential','568d1ac1-290e-4cea-9264-ed53ab1734d7',1,0,'delete_credential',100);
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
('bd749850-4a59-4000-96af-1259069ce21a','7d180efb-9ec3-4cb3-ade5-14cb86d04c5a'),
('bd749850-4a59-4000-96af-1259069ce21a','90b4c220-309e-48f1-972e-cff7d4dd0fad');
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
('afdafa1f-4771-45c8-8a1d-06fdae1b0fae','+');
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

-- Dump completed on 2026-11-19 11:12:01
