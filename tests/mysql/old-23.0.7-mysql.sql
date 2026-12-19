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
  `AUTHENTICATOR_FLOW` bit(1) NOT NULL DEFAULT b'0',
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
INSERT INTO `AUTHENTICATION_EXECUTION` VALUES ('03c0348a-e57b-42d0-8eb3-5ac6c020e9bd',NULL,'client-x509','3f65e48f-2ad8-4366-9557-2858bd7aa368','0e21d9d5-6904-48d1-8c83-77fc9543eba9',2,40,_binary '\0',NULL,NULL),('0c4d7925-12e7-4bb0-8eb3-0a67e17428e2',NULL,'reset-otp','3f65e48f-2ad8-4366-9557-2858bd7aa368','d021ed8f-ff1d-4522-b3cf-17407012e901',0,20,_binary '\0',NULL,NULL),('0d6959b8-b25d-42d8-b161-1cf4851f8b18',NULL,'client-secret','3f65e48f-2ad8-4366-9557-2858bd7aa368','0e21d9d5-6904-48d1-8c83-77fc9543eba9',2,10,_binary '\0',NULL,NULL),('0d9e68dc-064d-4c65-a210-9b6cfcc6247e',NULL,'registration-recaptcha-action','3f65e48f-2ad8-4366-9557-2858bd7aa368','994e2f71-291c-497a-9c9e-0105a0643cbd',3,60,_binary '\0',NULL,NULL),('0f2f1c90-da15-4ed8-abc9-b84f77dd7b64',NULL,'client-jwt','3f65e48f-2ad8-4366-9557-2858bd7aa368','0e21d9d5-6904-48d1-8c83-77fc9543eba9',2,20,_binary '\0',NULL,NULL),('183b3447-e0ad-4c14-8dbf-6ef15a311398',NULL,NULL,'3f65e48f-2ad8-4366-9557-2858bd7aa368','e6843a9b-ea46-4b33-b7bb-afc3e5fcfcd0',2,30,_binary '','2cda1578-c966-42ab-b9d3-2e59ca93f786',NULL),('1cee9783-ab47-4b26-990e-43d18dba8525',NULL,'direct-grant-validate-password','3f65e48f-2ad8-4366-9557-2858bd7aa368','fc45abff-afce-4e01-8089-a727f7167921',0,20,_binary '\0',NULL,NULL),('24b62356-ce8e-4827-9f67-66e61e69d7dd',NULL,NULL,'3f65e48f-2ad8-4366-9557-2858bd7aa368','2e3b0fee-1c8f-43b2-8cdb-cfcfd81bd3e0',0,20,_binary '','b0678bf2-c5e5-427e-a2e8-16cc15fad1c4',NULL),('2a9284d1-d406-497c-bd94-0e8b06e8b75f',NULL,'idp-email-verification','3f65e48f-2ad8-4366-9557-2858bd7aa368','b0678bf2-c5e5-427e-a2e8-16cc15fad1c4',2,10,_binary '\0',NULL,NULL),('2fa9d1e5-e7bf-4a78-9f29-338de583e146',NULL,'idp-review-profile','3f65e48f-2ad8-4366-9557-2858bd7aa368','cb6e7061-3aec-40c8-bd8b-57d03a8d3b24',0,10,_binary '\0',NULL,'a2569d10-7a3f-4cd4-906b-b4ceafc9f22e'),('346d4342-016d-406c-8796-2c0268abdfaf',NULL,'docker-http-basic-authenticator','3f65e48f-2ad8-4366-9557-2858bd7aa368','29686f95-9d35-4e34-8a5f-f18c0575555c',0,10,_binary '\0',NULL,NULL),('401975d8-ff04-4aa5-9958-30e5c338276f',NULL,NULL,'3f65e48f-2ad8-4366-9557-2858bd7aa368','11455f10-b10f-4819-9b6f-30b35f68dc9d',1,20,_binary '','3e038e90-056b-4840-bc06-7ddd6e599214',NULL),('550cd811-a8d4-4d86-906c-50d2f5c54372',NULL,'registration-password-action','3f65e48f-2ad8-4366-9557-2858bd7aa368','994e2f71-291c-497a-9c9e-0105a0643cbd',0,50,_binary '\0',NULL,NULL),('5bab0931-5987-4396-82a3-bef5937ab97b',NULL,'direct-grant-validate-otp','3f65e48f-2ad8-4366-9557-2858bd7aa368','5495df9a-9cec-4ace-8f64-4bd612a65f4b',0,20,_binary '\0',NULL,NULL),('5cea586e-b341-4ac8-92e5-285b45a4e7d3',NULL,'auth-otp-form','3f65e48f-2ad8-4366-9557-2858bd7aa368','ed744caa-447b-4344-aee7-9bfa7c163050',0,20,_binary '\0',NULL,NULL),('622e56c9-d034-4fb5-84ab-495964ea6929',NULL,'client-secret-jwt','3f65e48f-2ad8-4366-9557-2858bd7aa368','0e21d9d5-6904-48d1-8c83-77fc9543eba9',2,30,_binary '\0',NULL,NULL),('65bee3f1-fbb3-4ba3-8618-a2282d065942',NULL,NULL,'3f65e48f-2ad8-4366-9557-2858bd7aa368','cb6e7061-3aec-40c8-bd8b-57d03a8d3b24',0,20,_binary '','5698adcf-1260-44e5-b80d-c1531f317750',NULL),('720296d5-2ea4-4e1d-8f31-f1b5869e30b4',NULL,NULL,'3f65e48f-2ad8-4366-9557-2858bd7aa368','fc45abff-afce-4e01-8089-a727f7167921',1,30,_binary '','5495df9a-9cec-4ace-8f64-4bd612a65f4b',NULL),('721fdea7-da7c-416e-84a7-4df9ab2c727e',NULL,'conditional-user-configured','3f65e48f-2ad8-4366-9557-2858bd7aa368','5495df9a-9cec-4ace-8f64-4bd612a65f4b',0,10,_binary '\0',NULL,NULL),('74de95db-2184-465a-80ee-f09aeb1d9e3e',NULL,'auth-username-password-form','3f65e48f-2ad8-4366-9557-2858bd7aa368','2cda1578-c966-42ab-b9d3-2e59ca93f786',0,10,_binary '\0',NULL,NULL),('81978d4d-a75d-4074-8fcb-d41023873e49',NULL,'conditional-user-configured','3f65e48f-2ad8-4366-9557-2858bd7aa368','ed744caa-447b-4344-aee7-9bfa7c163050',0,10,_binary '\0',NULL,NULL),('8bf97b50-58b4-4a48-beec-def37d2f8ddb',NULL,'reset-credential-email','3f65e48f-2ad8-4366-9557-2858bd7aa368','4d4c8083-f1f8-4ea5-8811-5f327a6bb7d5',0,20,_binary '\0',NULL,NULL),('9160c51c-0771-41d4-a6ef-03c008ea58fd',NULL,'identity-provider-redirector','3f65e48f-2ad8-4366-9557-2858bd7aa368','e6843a9b-ea46-4b33-b7bb-afc3e5fcfcd0',2,25,_binary '\0',NULL,NULL),('924e1a63-ce24-417b-b877-b04bdd8e50a2',NULL,'registration-terms-and-conditions','3f65e48f-2ad8-4366-9557-2858bd7aa368','994e2f71-291c-497a-9c9e-0105a0643cbd',3,70,_binary '\0',NULL,NULL),('968a9ad1-9688-4aca-a422-73b92fabb3ca',NULL,NULL,'3f65e48f-2ad8-4366-9557-2858bd7aa368','2cda1578-c966-42ab-b9d3-2e59ca93f786',1,20,_binary '','ed744caa-447b-4344-aee7-9bfa7c163050',NULL),('9ac75cdd-63f7-4b2d-a6e9-802e082404e1',NULL,NULL,'3f65e48f-2ad8-4366-9557-2858bd7aa368','5698adcf-1260-44e5-b80d-c1531f317750',2,20,_binary '','2e3b0fee-1c8f-43b2-8cdb-cfcfd81bd3e0',NULL),('9d415116-b27b-40cc-b3ed-36a7b84cc676',NULL,'idp-username-password-form','3f65e48f-2ad8-4366-9557-2858bd7aa368','11455f10-b10f-4819-9b6f-30b35f68dc9d',0,10,_binary '\0',NULL,NULL),('a2c8d7c7-d36d-4c68-aec7-13fb4a526be5',NULL,'auth-cookie','3f65e48f-2ad8-4366-9557-2858bd7aa368','e6843a9b-ea46-4b33-b7bb-afc3e5fcfcd0',2,10,_binary '\0',NULL,NULL),('a4572f6c-b658-4e98-83ff-80337ba6a639',NULL,'conditional-user-configured','3f65e48f-2ad8-4366-9557-2858bd7aa368','3e038e90-056b-4840-bc06-7ddd6e599214',0,10,_binary '\0',NULL,NULL),('a864259d-0d0b-4652-9554-16d5ae1726f2',NULL,'direct-grant-validate-username','3f65e48f-2ad8-4366-9557-2858bd7aa368','fc45abff-afce-4e01-8089-a727f7167921',0,10,_binary '\0',NULL,NULL),('afeb1790-5eec-47be-b633-4652a5329a1f',NULL,'http-basic-authenticator','3f65e48f-2ad8-4366-9557-2858bd7aa368','b3922496-f176-4950-aa6a-87da396fdc83',0,10,_binary '\0',NULL,NULL),('b2e849a8-d55e-4b50-9c72-2d27e5b250e0',NULL,'reset-password','3f65e48f-2ad8-4366-9557-2858bd7aa368','4d4c8083-f1f8-4ea5-8811-5f327a6bb7d5',0,30,_binary '\0',NULL,NULL),('b637d800-6dd2-49f3-8e87-95903f70d4b7',NULL,'registration-user-creation','3f65e48f-2ad8-4366-9557-2858bd7aa368','994e2f71-291c-497a-9c9e-0105a0643cbd',0,20,_binary '\0',NULL,NULL),('b6d49d9d-54d7-4fbf-b7ae-e3b00131a694',NULL,'auth-otp-form','3f65e48f-2ad8-4366-9557-2858bd7aa368','3e038e90-056b-4840-bc06-7ddd6e599214',0,20,_binary '\0',NULL,NULL),('bb217712-2cf7-4308-b13a-c7631a86a094',NULL,'reset-credentials-choose-user','3f65e48f-2ad8-4366-9557-2858bd7aa368','4d4c8083-f1f8-4ea5-8811-5f327a6bb7d5',0,10,_binary '\0',NULL,NULL),('cb27d65d-5089-4950-b4a7-4110cdf17278',NULL,'conditional-user-configured','3f65e48f-2ad8-4366-9557-2858bd7aa368','d021ed8f-ff1d-4522-b3cf-17407012e901',0,10,_binary '\0',NULL,NULL),('cc8eb938-7c8e-4bd8-bbab-949f3b979fb9',NULL,'registration-page-form','3f65e48f-2ad8-4366-9557-2858bd7aa368','6f3dfba5-5edd-463c-9b69-04c6b53b3a3c',0,10,_binary '','994e2f71-291c-497a-9c9e-0105a0643cbd',NULL),('d0a5e773-5014-4fe0-ac61-28f9fff86ec1',NULL,NULL,'3f65e48f-2ad8-4366-9557-2858bd7aa368','4d4c8083-f1f8-4ea5-8811-5f327a6bb7d5',1,40,_binary '','d021ed8f-ff1d-4522-b3cf-17407012e901',NULL),('db9bc320-2547-4541-9f51-2058dbeefb47',NULL,'idp-create-user-if-unique','3f65e48f-2ad8-4366-9557-2858bd7aa368','5698adcf-1260-44e5-b80d-c1531f317750',2,10,_binary '\0',NULL,'d112ad47-7318-4763-9292-19070d6319c2'),('f5812ebc-3c69-4ea7-b2d6-8f9bbd06d20f',NULL,'auth-spnego','3f65e48f-2ad8-4366-9557-2858bd7aa368','e6843a9b-ea46-4b33-b7bb-afc3e5fcfcd0',3,20,_binary '\0',NULL,NULL),('f58f428c-49a3-44fc-9863-f6ef56b9a46e',NULL,NULL,'3f65e48f-2ad8-4366-9557-2858bd7aa368','b0678bf2-c5e5-427e-a2e8-16cc15fad1c4',2,20,_binary '','11455f10-b10f-4819-9b6f-30b35f68dc9d',NULL),('f5d6ebce-ccc9-409c-99c1-44005cf16f33',NULL,'idp-confirm-link','3f65e48f-2ad8-4366-9557-2858bd7aa368','2e3b0fee-1c8f-43b2-8cdb-cfcfd81bd3e0',0,10,_binary '\0',NULL,NULL);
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
  `TOP_LEVEL` bit(1) NOT NULL DEFAULT b'0',
  `BUILT_IN` bit(1) NOT NULL DEFAULT b'0',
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
INSERT INTO `AUTHENTICATION_FLOW` VALUES ('0e21d9d5-6904-48d1-8c83-77fc9543eba9','clients','Base authentication for clients','3f65e48f-2ad8-4366-9557-2858bd7aa368','client-flow',_binary '',_binary ''),('11455f10-b10f-4819-9b6f-30b35f68dc9d','Verify Existing Account by Re-authentication','Reauthentication of existing account','3f65e48f-2ad8-4366-9557-2858bd7aa368','basic-flow',_binary '\0',_binary ''),('29686f95-9d35-4e34-8a5f-f18c0575555c','docker auth','Used by Docker clients to authenticate against the IDP','3f65e48f-2ad8-4366-9557-2858bd7aa368','basic-flow',_binary '',_binary ''),('2cda1578-c966-42ab-b9d3-2e59ca93f786','forms','Username, password, otp and other auth forms.','3f65e48f-2ad8-4366-9557-2858bd7aa368','basic-flow',_binary '\0',_binary ''),('2e3b0fee-1c8f-43b2-8cdb-cfcfd81bd3e0','Handle Existing Account','Handle what to do if there is existing account with same email/username like authenticated identity provider','3f65e48f-2ad8-4366-9557-2858bd7aa368','basic-flow',_binary '\0',_binary ''),('3e038e90-056b-4840-bc06-7ddd6e599214','First broker login - Conditional OTP','Flow to determine if the OTP is required for the authentication','3f65e48f-2ad8-4366-9557-2858bd7aa368','basic-flow',_binary '\0',_binary ''),('4d4c8083-f1f8-4ea5-8811-5f327a6bb7d5','reset credentials','Reset credentials for a user if they forgot their password or something','3f65e48f-2ad8-4366-9557-2858bd7aa368','basic-flow',_binary '',_binary ''),('5495df9a-9cec-4ace-8f64-4bd612a65f4b','Direct Grant - Conditional OTP','Flow to determine if the OTP is required for the authentication','3f65e48f-2ad8-4366-9557-2858bd7aa368','basic-flow',_binary '\0',_binary ''),('5698adcf-1260-44e5-b80d-c1531f317750','User creation or linking','Flow for the existing/non-existing user alternatives','3f65e48f-2ad8-4366-9557-2858bd7aa368','basic-flow',_binary '\0',_binary ''),('6f3dfba5-5edd-463c-9b69-04c6b53b3a3c','registration','registration flow','3f65e48f-2ad8-4366-9557-2858bd7aa368','basic-flow',_binary '',_binary ''),('994e2f71-291c-497a-9c9e-0105a0643cbd','registration form','registration form','3f65e48f-2ad8-4366-9557-2858bd7aa368','form-flow',_binary '\0',_binary ''),('b0678bf2-c5e5-427e-a2e8-16cc15fad1c4','Account verification options','Method with which to verity the existing account','3f65e48f-2ad8-4366-9557-2858bd7aa368','basic-flow',_binary '\0',_binary ''),('b3922496-f176-4950-aa6a-87da396fdc83','saml ecp','SAML ECP Profile Authentication Flow','3f65e48f-2ad8-4366-9557-2858bd7aa368','basic-flow',_binary '',_binary ''),('cb6e7061-3aec-40c8-bd8b-57d03a8d3b24','first broker login','Actions taken after first broker login with identity provider account, which is not yet linked to any Keycloak account','3f65e48f-2ad8-4366-9557-2858bd7aa368','basic-flow',_binary '',_binary ''),('d021ed8f-ff1d-4522-b3cf-17407012e901','Reset - Conditional OTP','Flow to determine if the OTP should be reset or not. Set to REQUIRED to force.','3f65e48f-2ad8-4366-9557-2858bd7aa368','basic-flow',_binary '\0',_binary ''),('e6843a9b-ea46-4b33-b7bb-afc3e5fcfcd0','browser','browser based authentication','3f65e48f-2ad8-4366-9557-2858bd7aa368','basic-flow',_binary '',_binary ''),('ed744caa-447b-4344-aee7-9bfa7c163050','Browser - Conditional OTP','Flow to determine if the OTP is required for the authentication','3f65e48f-2ad8-4366-9557-2858bd7aa368','basic-flow',_binary '\0',_binary ''),('fc45abff-afce-4e01-8089-a727f7167921','direct grant','OpenID Connect Resource Owner Grant','3f65e48f-2ad8-4366-9557-2858bd7aa368','basic-flow',_binary '',_binary '');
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
INSERT INTO `AUTHENTICATOR_CONFIG` VALUES ('a2569d10-7a3f-4cd4-906b-b4ceafc9f22e','review profile config','3f65e48f-2ad8-4366-9557-2858bd7aa368'),('d112ad47-7318-4763-9292-19070d6319c2','create unique user config','3f65e48f-2ad8-4366-9557-2858bd7aa368');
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
INSERT INTO `AUTHENTICATOR_CONFIG_ENTRY` VALUES ('a2569d10-7a3f-4cd4-906b-b4ceafc9f22e','missing','update.profile.on.first.login'),('d112ad47-7318-4763-9292-19070d6319c2','false','require.password.update.after.registration');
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
  `ENABLED` bit(1) NOT NULL DEFAULT b'0',
  `FULL_SCOPE_ALLOWED` bit(1) NOT NULL DEFAULT b'0',
  `CLIENT_ID` varchar(255) DEFAULT NULL,
  `NOT_BEFORE` int DEFAULT NULL,
  `PUBLIC_CLIENT` bit(1) NOT NULL DEFAULT b'0',
  `SECRET` varchar(255) DEFAULT NULL,
  `BASE_URL` varchar(255) DEFAULT NULL,
  `BEARER_ONLY` bit(1) NOT NULL DEFAULT b'0',
  `MANAGEMENT_URL` varchar(255) DEFAULT NULL,
  `SURROGATE_AUTH_REQUIRED` bit(1) NOT NULL DEFAULT b'0',
  `REALM_ID` varchar(36) DEFAULT NULL,
  `PROTOCOL` varchar(255) DEFAULT NULL,
  `NODE_REREG_TIMEOUT` int DEFAULT '0',
  `FRONTCHANNEL_LOGOUT` bit(1) NOT NULL DEFAULT b'0',
  `CONSENT_REQUIRED` bit(1) NOT NULL DEFAULT b'0',
  `NAME` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci DEFAULT NULL,
  `SERVICE_ACCOUNTS_ENABLED` bit(1) NOT NULL DEFAULT b'0',
  `CLIENT_AUTHENTICATOR_TYPE` varchar(255) DEFAULT NULL,
  `ROOT_URL` varchar(255) DEFAULT NULL,
  `DESCRIPTION` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci DEFAULT NULL,
  `REGISTRATION_TOKEN` varchar(255) DEFAULT NULL,
  `STANDARD_FLOW_ENABLED` bit(1) NOT NULL DEFAULT b'1',
  `IMPLICIT_FLOW_ENABLED` bit(1) NOT NULL DEFAULT b'0',
  `DIRECT_ACCESS_GRANTS_ENABLED` bit(1) NOT NULL DEFAULT b'0',
  `ALWAYS_DISPLAY_IN_CONSOLE` bit(1) NOT NULL DEFAULT b'0',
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
INSERT INTO `CLIENT` VALUES ('3449dba4-3c6b-49e2-a578-b9d11d652e87',_binary '',_binary '\0','account-console',0,_binary '',NULL,'/realms/master/account/',_binary '\0',NULL,_binary '\0','3f65e48f-2ad8-4366-9557-2858bd7aa368','openid-connect',0,_binary '\0',_binary '\0','${client_account-console}',_binary '\0','client-secret','${authBaseUrl}',NULL,NULL,_binary '',_binary '\0',_binary '\0',_binary '\0'),('3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af',_binary '',_binary '\0','account',0,_binary '',NULL,'/realms/master/account/',_binary '\0',NULL,_binary '\0','3f65e48f-2ad8-4366-9557-2858bd7aa368','openid-connect',0,_binary '\0',_binary '\0','${client_account}',_binary '\0','client-secret','${authBaseUrl}',NULL,NULL,_binary '',_binary '\0',_binary '\0',_binary '\0'),('4d93b99c-9841-4702-ab33-3b82554dd45b',_binary '',_binary '\0','master-realm',0,_binary '\0',NULL,NULL,_binary '',NULL,_binary '\0','3f65e48f-2ad8-4366-9557-2858bd7aa368',NULL,0,_binary '\0',_binary '\0','master Realm',_binary '\0','client-secret',NULL,NULL,NULL,_binary '',_binary '\0',_binary '\0',_binary '\0'),('50635354-3488-4ec3-9c85-44668d9a6416',_binary '',_binary '\0','admin-cli',0,_binary '',NULL,NULL,_binary '\0',NULL,_binary '\0','3f65e48f-2ad8-4366-9557-2858bd7aa368','openid-connect',0,_binary '\0',_binary '\0','${client_admin-cli}',_binary '\0','client-secret',NULL,NULL,NULL,_binary '\0',_binary '\0',_binary '',_binary '\0'),('801007b0-808a-47e1-9ef7-3f6e5b862506',_binary '',_binary '\0','security-admin-console',0,_binary '',NULL,'/admin/master/console/',_binary '\0',NULL,_binary '\0','3f65e48f-2ad8-4366-9557-2858bd7aa368','openid-connect',0,_binary '\0',_binary '\0','${client_security-admin-console}',_binary '\0','client-secret','${authAdminUrl}',NULL,NULL,_binary '',_binary '\0',_binary '\0',_binary '\0'),('b4e01c2a-a3c9-42e2-9e25-4f010f6408ee',_binary '',_binary '\0','broker',0,_binary '\0',NULL,NULL,_binary '',NULL,_binary '\0','3f65e48f-2ad8-4366-9557-2858bd7aa368','openid-connect',0,_binary '\0',_binary '\0','${client_broker}',_binary '\0','client-secret',NULL,NULL,NULL,_binary '',_binary '\0',_binary '\0',_binary '\0');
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
  KEY `IDX_CLIENT_ATT_BY_NAME_VALUE` (`NAME`),
  CONSTRAINT `FK3C47C64BEACCA966` FOREIGN KEY (`CLIENT_ID`) REFERENCES `CLIENT` (`ID`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Dumping data for table `CLIENT_ATTRIBUTES`
--

LOCK TABLES `CLIENT_ATTRIBUTES` WRITE;
/*!40000 ALTER TABLE `CLIENT_ATTRIBUTES` DISABLE KEYS */;
INSERT INTO `CLIENT_ATTRIBUTES` VALUES ('3449dba4-3c6b-49e2-a578-b9d11d652e87','pkce.code.challenge.method','S256'),('3449dba4-3c6b-49e2-a578-b9d11d652e87','post.logout.redirect.uris','+'),('3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af','post.logout.redirect.uris','+'),('801007b0-808a-47e1-9ef7-3f6e5b862506','pkce.code.challenge.method','S256'),('801007b0-808a-47e1-9ef7-3f6e5b862506','post.logout.redirect.uris','+');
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
INSERT INTO `CLIENT_SCOPE` VALUES ('32a292f6-344d-4da9-9115-327a9a107b6e','web-origins','3f65e48f-2ad8-4366-9557-2858bd7aa368','OpenID Connect scope for add allowed web origins to the access token','openid-connect'),('5e74d956-c448-4cb7-8b8c-11eacaf0b049','phone','3f65e48f-2ad8-4366-9557-2858bd7aa368','OpenID Connect built-in scope: phone','openid-connect'),('64ecd339-6050-4274-a82c-67670b5a7253','microprofile-jwt','3f65e48f-2ad8-4366-9557-2858bd7aa368','Microprofile - JWT built-in scope','openid-connect'),('7193fa07-24bc-4f52-a431-aceee65b2687','offline_access','3f65e48f-2ad8-4366-9557-2858bd7aa368','OpenID Connect built-in scope: offline_access','openid-connect'),('8489b6b9-8283-45c0-be15-e9cdd9019452','address','3f65e48f-2ad8-4366-9557-2858bd7aa368','OpenID Connect built-in scope: address','openid-connect'),('8cc15cc7-950e-4f81-bd7d-e553a8e5e123','role_list','3f65e48f-2ad8-4366-9557-2858bd7aa368','SAML role list','saml'),('a5832a2e-2d2b-45a0-bb74-18db72d9c5b2','acr','3f65e48f-2ad8-4366-9557-2858bd7aa368','OpenID Connect scope for add acr (authentication context class reference) to the token','openid-connect'),('b958dbf6-9422-4c17-bc15-5ee6462228de','roles','3f65e48f-2ad8-4366-9557-2858bd7aa368','OpenID Connect scope for add user roles to the access token','openid-connect'),('f6d2ecb7-3be2-4507-8c17-72cdf51d71e3','email','3f65e48f-2ad8-4366-9557-2858bd7aa368','OpenID Connect built-in scope: email','openid-connect'),('ff9b50fe-1948-4e00-9600-c50c3a83a232','profile','3f65e48f-2ad8-4366-9557-2858bd7aa368','OpenID Connect built-in scope: profile','openid-connect');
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
INSERT INTO `CLIENT_SCOPE_ATTRIBUTES` VALUES ('32a292f6-344d-4da9-9115-327a9a107b6e','','consent.screen.text'),('32a292f6-344d-4da9-9115-327a9a107b6e','false','display.on.consent.screen'),('32a292f6-344d-4da9-9115-327a9a107b6e','false','include.in.token.scope'),('5e74d956-c448-4cb7-8b8c-11eacaf0b049','${phoneScopeConsentText}','consent.screen.text'),('5e74d956-c448-4cb7-8b8c-11eacaf0b049','true','display.on.consent.screen'),('5e74d956-c448-4cb7-8b8c-11eacaf0b049','true','include.in.token.scope'),('64ecd339-6050-4274-a82c-67670b5a7253','false','display.on.consent.screen'),('64ecd339-6050-4274-a82c-67670b5a7253','true','include.in.token.scope'),('7193fa07-24bc-4f52-a431-aceee65b2687','${offlineAccessScopeConsentText}','consent.screen.text'),('7193fa07-24bc-4f52-a431-aceee65b2687','true','display.on.consent.screen'),('8489b6b9-8283-45c0-be15-e9cdd9019452','${addressScopeConsentText}','consent.screen.text'),('8489b6b9-8283-45c0-be15-e9cdd9019452','true','display.on.consent.screen'),('8489b6b9-8283-45c0-be15-e9cdd9019452','true','include.in.token.scope'),('8cc15cc7-950e-4f81-bd7d-e553a8e5e123','${samlRoleListScopeConsentText}','consent.screen.text'),('8cc15cc7-950e-4f81-bd7d-e553a8e5e123','true','display.on.consent.screen'),('a5832a2e-2d2b-45a0-bb74-18db72d9c5b2','false','display.on.consent.screen'),('a5832a2e-2d2b-45a0-bb74-18db72d9c5b2','false','include.in.token.scope'),('b958dbf6-9422-4c17-bc15-5ee6462228de','${rolesScopeConsentText}','consent.screen.text'),('b958dbf6-9422-4c17-bc15-5ee6462228de','true','display.on.consent.screen'),('b958dbf6-9422-4c17-bc15-5ee6462228de','false','include.in.token.scope'),('f6d2ecb7-3be2-4507-8c17-72cdf51d71e3','${emailScopeConsentText}','consent.screen.text'),('f6d2ecb7-3be2-4507-8c17-72cdf51d71e3','true','display.on.consent.screen'),('f6d2ecb7-3be2-4507-8c17-72cdf51d71e3','true','include.in.token.scope'),('ff9b50fe-1948-4e00-9600-c50c3a83a232','${profileScopeConsentText}','consent.screen.text'),('ff9b50fe-1948-4e00-9600-c50c3a83a232','true','display.on.consent.screen'),('ff9b50fe-1948-4e00-9600-c50c3a83a232','true','include.in.token.scope');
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
  `DEFAULT_SCOPE` bit(1) NOT NULL DEFAULT b'0',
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
INSERT INTO `CLIENT_SCOPE_CLIENT` VALUES ('3449dba4-3c6b-49e2-a578-b9d11d652e87','32a292f6-344d-4da9-9115-327a9a107b6e',_binary ''),('3449dba4-3c6b-49e2-a578-b9d11d652e87','5e74d956-c448-4cb7-8b8c-11eacaf0b049',_binary '\0'),('3449dba4-3c6b-49e2-a578-b9d11d652e87','64ecd339-6050-4274-a82c-67670b5a7253',_binary '\0'),('3449dba4-3c6b-49e2-a578-b9d11d652e87','7193fa07-24bc-4f52-a431-aceee65b2687',_binary '\0'),('3449dba4-3c6b-49e2-a578-b9d11d652e87','8489b6b9-8283-45c0-be15-e9cdd9019452',_binary '\0'),('3449dba4-3c6b-49e2-a578-b9d11d652e87','a5832a2e-2d2b-45a0-bb74-18db72d9c5b2',_binary ''),('3449dba4-3c6b-49e2-a578-b9d11d652e87','b958dbf6-9422-4c17-bc15-5ee6462228de',_binary ''),('3449dba4-3c6b-49e2-a578-b9d11d652e87','f6d2ecb7-3be2-4507-8c17-72cdf51d71e3',_binary ''),('3449dba4-3c6b-49e2-a578-b9d11d652e87','ff9b50fe-1948-4e00-9600-c50c3a83a232',_binary ''),('3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af','32a292f6-344d-4da9-9115-327a9a107b6e',_binary ''),('3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af','5e74d956-c448-4cb7-8b8c-11eacaf0b049',_binary '\0'),('3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af','64ecd339-6050-4274-a82c-67670b5a7253',_binary '\0'),('3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af','7193fa07-24bc-4f52-a431-aceee65b2687',_binary '\0'),('3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af','8489b6b9-8283-45c0-be15-e9cdd9019452',_binary '\0'),('3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af','a5832a2e-2d2b-45a0-bb74-18db72d9c5b2',_binary ''),('3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af','b958dbf6-9422-4c17-bc15-5ee6462228de',_binary ''),('3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af','f6d2ecb7-3be2-4507-8c17-72cdf51d71e3',_binary ''),('3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af','ff9b50fe-1948-4e00-9600-c50c3a83a232',_binary ''),('4d93b99c-9841-4702-ab33-3b82554dd45b','32a292f6-344d-4da9-9115-327a9a107b6e',_binary ''),('4d93b99c-9841-4702-ab33-3b82554dd45b','5e74d956-c448-4cb7-8b8c-11eacaf0b049',_binary '\0'),('4d93b99c-9841-4702-ab33-3b82554dd45b','64ecd339-6050-4274-a82c-67670b5a7253',_binary '\0'),('4d93b99c-9841-4702-ab33-3b82554dd45b','7193fa07-24bc-4f52-a431-aceee65b2687',_binary '\0'),('4d93b99c-9841-4702-ab33-3b82554dd45b','8489b6b9-8283-45c0-be15-e9cdd9019452',_binary '\0'),('4d93b99c-9841-4702-ab33-3b82554dd45b','a5832a2e-2d2b-45a0-bb74-18db72d9c5b2',_binary ''),('4d93b99c-9841-4702-ab33-3b82554dd45b','b958dbf6-9422-4c17-bc15-5ee6462228de',_binary ''),('4d93b99c-9841-4702-ab33-3b82554dd45b','f6d2ecb7-3be2-4507-8c17-72cdf51d71e3',_binary ''),('4d93b99c-9841-4702-ab33-3b82554dd45b','ff9b50fe-1948-4e00-9600-c50c3a83a232',_binary ''),('50635354-3488-4ec3-9c85-44668d9a6416','32a292f6-344d-4da9-9115-327a9a107b6e',_binary ''),('50635354-3488-4ec3-9c85-44668d9a6416','5e74d956-c448-4cb7-8b8c-11eacaf0b049',_binary '\0'),('50635354-3488-4ec3-9c85-44668d9a6416','64ecd339-6050-4274-a82c-67670b5a7253',_binary '\0'),('50635354-3488-4ec3-9c85-44668d9a6416','7193fa07-24bc-4f52-a431-aceee65b2687',_binary '\0'),('50635354-3488-4ec3-9c85-44668d9a6416','8489b6b9-8283-45c0-be15-e9cdd9019452',_binary '\0'),('50635354-3488-4ec3-9c85-44668d9a6416','a5832a2e-2d2b-45a0-bb74-18db72d9c5b2',_binary ''),('50635354-3488-4ec3-9c85-44668d9a6416','b958dbf6-9422-4c17-bc15-5ee6462228de',_binary ''),('50635354-3488-4ec3-9c85-44668d9a6416','f6d2ecb7-3be2-4507-8c17-72cdf51d71e3',_binary ''),('50635354-3488-4ec3-9c85-44668d9a6416','ff9b50fe-1948-4e00-9600-c50c3a83a232',_binary ''),('801007b0-808a-47e1-9ef7-3f6e5b862506','32a292f6-344d-4da9-9115-327a9a107b6e',_binary ''),('801007b0-808a-47e1-9ef7-3f6e5b862506','5e74d956-c448-4cb7-8b8c-11eacaf0b049',_binary '\0'),('801007b0-808a-47e1-9ef7-3f6e5b862506','64ecd339-6050-4274-a82c-67670b5a7253',_binary '\0'),('801007b0-808a-47e1-9ef7-3f6e5b862506','7193fa07-24bc-4f52-a431-aceee65b2687',_binary '\0'),('801007b0-808a-47e1-9ef7-3f6e5b862506','8489b6b9-8283-45c0-be15-e9cdd9019452',_binary '\0'),('801007b0-808a-47e1-9ef7-3f6e5b862506','a5832a2e-2d2b-45a0-bb74-18db72d9c5b2',_binary ''),('801007b0-808a-47e1-9ef7-3f6e5b862506','b958dbf6-9422-4c17-bc15-5ee6462228de',_binary ''),('801007b0-808a-47e1-9ef7-3f6e5b862506','f6d2ecb7-3be2-4507-8c17-72cdf51d71e3',_binary ''),('801007b0-808a-47e1-9ef7-3f6e5b862506','ff9b50fe-1948-4e00-9600-c50c3a83a232',_binary ''),('b4e01c2a-a3c9-42e2-9e25-4f010f6408ee','32a292f6-344d-4da9-9115-327a9a107b6e',_binary ''),('b4e01c2a-a3c9-42e2-9e25-4f010f6408ee','5e74d956-c448-4cb7-8b8c-11eacaf0b049',_binary '\0'),('b4e01c2a-a3c9-42e2-9e25-4f010f6408ee','64ecd339-6050-4274-a82c-67670b5a7253',_binary '\0'),('b4e01c2a-a3c9-42e2-9e25-4f010f6408ee','7193fa07-24bc-4f52-a431-aceee65b2687',_binary '\0'),('b4e01c2a-a3c9-42e2-9e25-4f010f6408ee','8489b6b9-8283-45c0-be15-e9cdd9019452',_binary '\0'),('b4e01c2a-a3c9-42e2-9e25-4f010f6408ee','a5832a2e-2d2b-45a0-bb74-18db72d9c5b2',_binary ''),('b4e01c2a-a3c9-42e2-9e25-4f010f6408ee','b958dbf6-9422-4c17-bc15-5ee6462228de',_binary ''),('b4e01c2a-a3c9-42e2-9e25-4f010f6408ee','f6d2ecb7-3be2-4507-8c17-72cdf51d71e3',_binary ''),('b4e01c2a-a3c9-42e2-9e25-4f010f6408ee','ff9b50fe-1948-4e00-9600-c50c3a83a232',_binary '');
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
INSERT INTO `CLIENT_SCOPE_ROLE_MAPPING` VALUES ('7193fa07-24bc-4f52-a431-aceee65b2687','2bd98601-b548-4017-81dc-f6e307842e9a');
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
INSERT INTO `COMPONENT` VALUES ('1f99d98d-88e9-4a1e-9a09-1954d332f0d8','Allowed Protocol Mapper Types','3f65e48f-2ad8-4366-9557-2858bd7aa368','allowed-protocol-mappers','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','3f65e48f-2ad8-4366-9557-2858bd7aa368','authenticated'),('26b02ef4-b967-4c52-97cc-cf6d8b25a15a','Trusted Hosts','3f65e48f-2ad8-4366-9557-2858bd7aa368','trusted-hosts','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','3f65e48f-2ad8-4366-9557-2858bd7aa368','anonymous'),('30280ea0-72d1-4637-aee0-ac1d3ca05e60','Allowed Client Scopes','3f65e48f-2ad8-4366-9557-2858bd7aa368','allowed-client-templates','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','3f65e48f-2ad8-4366-9557-2858bd7aa368','anonymous'),('427f9fa9-90f0-454e-9822-2495a590d2c1','Full Scope Disabled','3f65e48f-2ad8-4366-9557-2858bd7aa368','scope','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','3f65e48f-2ad8-4366-9557-2858bd7aa368','anonymous'),('582dab5e-8afa-4770-a445-3ad711a31e29','rsa-enc-generated','3f65e48f-2ad8-4366-9557-2858bd7aa368','rsa-enc-generated','org.keycloak.keys.KeyProvider','3f65e48f-2ad8-4366-9557-2858bd7aa368',NULL),('6035478b-769e-4dab-9163-9f56365025e8','hmac-generated','3f65e48f-2ad8-4366-9557-2858bd7aa368','hmac-generated','org.keycloak.keys.KeyProvider','3f65e48f-2ad8-4366-9557-2858bd7aa368',NULL),('6ca096dd-c4b7-4408-b9bc-c31b80062251','Allowed Protocol Mapper Types','3f65e48f-2ad8-4366-9557-2858bd7aa368','allowed-protocol-mappers','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','3f65e48f-2ad8-4366-9557-2858bd7aa368','anonymous'),('7e204bec-e7b4-4d11-b5b0-12f9e2c9d182','rsa-generated','3f65e48f-2ad8-4366-9557-2858bd7aa368','rsa-generated','org.keycloak.keys.KeyProvider','3f65e48f-2ad8-4366-9557-2858bd7aa368',NULL),('9f742043-3825-49f5-bcfa-43b162704be5','Consent Required','3f65e48f-2ad8-4366-9557-2858bd7aa368','consent-required','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','3f65e48f-2ad8-4366-9557-2858bd7aa368','anonymous'),('b3484fcc-2915-4b69-b757-d6a5d1d28882','Max Clients Limit','3f65e48f-2ad8-4366-9557-2858bd7aa368','max-clients','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','3f65e48f-2ad8-4366-9557-2858bd7aa368','anonymous'),('e9f81052-3a48-4386-91c0-71ccd4449c2f','aes-generated','3f65e48f-2ad8-4366-9557-2858bd7aa368','aes-generated','org.keycloak.keys.KeyProvider','3f65e48f-2ad8-4366-9557-2858bd7aa368',NULL),('ecf43888-2f19-4b13-a3b2-5e2cc92d71d6','Allowed Client Scopes','3f65e48f-2ad8-4366-9557-2858bd7aa368','allowed-client-templates','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','3f65e48f-2ad8-4366-9557-2858bd7aa368','authenticated');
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
INSERT INTO `COMPONENT_CONFIG` VALUES ('01216a3a-9939-4ed9-ad09-aadae89e50b6','e9f81052-3a48-4386-91c0-71ccd4449c2f','priority','100'),('0b6f5222-18ea-4c9b-a40f-030adc619b28','582dab5e-8afa-4770-a445-3ad711a31e29','algorithm','RSA-OAEP'),('11ffb47f-c1be-4349-abf4-968a0a61b83d','7e204bec-e7b4-4d11-b5b0-12f9e2c9d182','privateKey','MIIEpAIBAAKCAQEAx7VTzcFm2UNvA2H0qwUJbwml93AIKWnEe8RI/NLo8TgqSQLw3rYjOtr2aA6OjVrPNciPBCekqpsCmNBX7+Bd3hWTiZEDgA9PbGSjzxhc1mxuk8R2xzs698biJzLZLcauzih1RygSR9lDvh7g18xZKpvi6GfUSw3a1zZQ1H4z3SsUgf/FF7j7wWorxi7h8Vktsqrx1j+DQWxGtNOii3SnnBbM0lPelacvXpvQniuXST1YrALUo645lrOiWJOtfeAZcWY6bfzfLHmL+KbmSDSMDLgG8NbvCWQTdYlC8RHO5HRlxy8hqkVZ7tLDIB+hrz+p9qBLgod90kBPskcj9xkzCQIDAQABAoIBAC8f1gkYyHSfCWySakIKu7mkXLHhEUP4bcFIxXJHMGlvN+cnlv/umayTK47NVIz9byTBUSIJWr1ZO4kkrINxfaTgkYJmIh3PPw4UR2UgWhPM3WDn/KExlE4Qc6ANSxsWpXwHJvll9r5Wgbo0nhi94xJ/W1E84ubc+5VJ/1PM/d8Dlyop33QrM5w6ZTrbz+xXqYcjokhBAfp1DSjNi3uKvkvDggoYy+iWQp5V+InvR5NENLKXOL6Pcsni8zxNUG4PHNs3k9L5ngbR3WIntA/6ZlDPKbTHAWtTzhJ1PM5h2v195IxMenvLQ/bmvxmf/jKJb+uEskWN8QI+SGkoTOxSUekCgYEA4/K+xNrJ6DkzUu1HU1Q6T8t1VYwhkOT/5OHShjEtFURZXsPLZOhpJE/EwfGGYJki400cj/yxf4SwkCswzQjR2iAApkXE2S511DXKDkkkFZ3ORAl9v8i+86W/a9QaP9YLG5wWTYUggSRz14pmkK+R3XIqaywA/0EyBIIo3b09bKUCgYEA4EjqR9eDUkgGnhfAUcAQkxUJXwIgfgDUUJPMMOcvEOoyYzIRrvMW33g2nhvEc3DDT3DDO/kqpFiNl90Szy9pfp+ZZGf2DjZdxLkA2F2lfmrIgyWUbaGD/BeLiwVALNw4q3pmEK/e98sg93sm8mGtNkHR+mxKWCAFHsZCivswa5UCgYBB1o4VK6Bfq43QaOpN/ijtfTWBpPzY7dufTz5QNgnwd5Jcla68kYg0zbllzw3h/rkd79rNF85op3mb2m24+tAp8U5euA4YMJwl0/dtUuDSQYcfDaK9bw0AMKJuUY/XWkpRCi9C6q2tv0qaOcZQCfXWgTARTl9nWnxI4xNMoGkKZQKBgQCJx8FEiPw/W8fU7rpSfi6wbEfpeaEERvYm2eSiViLvvS9fCK8cTnFKrsq+rkgssqUI9Di7awHrHAs/s6uOY43nH5xXthXN/U/1PcFrKXw1ANxU1I0uG/68qqoqqPsXk+GsVfDFZ4UNrFeAMMNoOuDxZ9XahRPWtzTuBtVyE4VXUQKBgQC3516+3qtusq8Fm578dFh5kAw+UenXHhp8At8YlbwQeX+xJfDb716nGTJVrmpyBdsJBZpFvXgvEkZk9v5G1xT4274K8N+DZFcQWEXFuNYu2yzjkAjU3ysw0uBtdCWzkqWlen0Va6C7EIick8Rj7R6PIpsWRBfuRMkM7hM+giYYyA=='),('19530e49-c932-4d34-995f-ca731cf880a2','1f99d98d-88e9-4a1e-9a09-1954d332f0d8','allowed-protocol-mapper-types','saml-user-property-mapper'),('1b10a98b-7387-4afd-87f0-c0ea6ba88db6','6ca096dd-c4b7-4408-b9bc-c31b80062251','allowed-protocol-mapper-types','oidc-full-name-mapper'),('2bf62734-71f1-436f-a198-719f0cf364ad','1f99d98d-88e9-4a1e-9a09-1954d332f0d8','allowed-protocol-mapper-types','oidc-usermodel-attribute-mapper'),('2f7fc3c8-b7c5-46e2-a767-200d9bb497a1','e9f81052-3a48-4386-91c0-71ccd4449c2f','kid','2efba6d2-8972-4ee0-aec4-c98dc08c9365'),('39a7a5cb-0119-4147-b8a0-2629ccf2ba0b','6035478b-769e-4dab-9163-9f56365025e8','algorithm','HS256'),('3ab1d16f-1550-4896-b627-3d663a1d0957','7e204bec-e7b4-4d11-b5b0-12f9e2c9d182','certificate','MIICmzCCAYMCBgGh93BOLTANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMDUyOTU0WhcNMzYxMTIwMDUzMTM0WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDHtVPNwWbZQ28DYfSrBQlvCaX3cAgpacR7xEj80ujxOCpJAvDetiM62vZoDo6NWs81yI8EJ6SqmwKY0Ffv4F3eFZOJkQOAD09sZKPPGFzWbG6TxHbHOzr3xuInMtktxq7OKHVHKBJH2UO+HuDXzFkqm+LoZ9RLDdrXNlDUfjPdKxSB/8UXuPvBaivGLuHxWS2yqvHWP4NBbEa006KLdKecFszSU96Vpy9em9CeK5dJPVisAtSjrjmWs6JYk6194BlxZjpt/N8seYv4puZINIwMuAbw1u8JZBN1iULxEc7kdGXHLyGqRVnu0sMgH6GvP6n2oEuCh33SQE+yRyP3GTMJAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAJbkdx3PSE4EwWVECGR9iW2Dv8pQAnt8oxxZT2rTaFotyN9VuRfoj0P0SZqSuCkCzw2ghCQ2uiFuhrHUAHq4Kr4OMdCBbYQmulKPPJ5enstK0acauS9P9bRfb4n8HlrUetc6DiGlVtKNroxiF+RayGEYAWmRoEyrz7BpTVTORQKjjapvtBNkX1fjVywha6EBSAV91dD6jOqihWcfGoxm3SVCDXFA5VUYIODhCjhJqWbV1b/eONo9gjArZu0YLzGVe2gsW4ydwJpv6vXYoDVrmwtEFM6FueIWB/Heb2exX5JJPA8/mvWjxTC1fFR/etPkE4v5UpLxWp0PFt9Z3/AJ/EI='),('4285e5fe-9d3f-4a79-9328-6622f446ed99','ecf43888-2f19-4b13-a3b2-5e2cc92d71d6','allow-default-scopes','true'),('4c225f85-d188-4c7c-842e-e972010f9e2e','582dab5e-8afa-4770-a445-3ad711a31e29','keyUse','ENC'),('4e481aac-ec16-4b2a-b281-3e0e115bc449','6ca096dd-c4b7-4408-b9bc-c31b80062251','allowed-protocol-mapper-types','oidc-sha256-pairwise-sub-mapper'),('4fb05052-45ed-4a52-b9a1-41a62a1547a8','582dab5e-8afa-4770-a445-3ad711a31e29','certificate','MIICmzCCAYMCBgGh93BO6jANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMDUyOTU1WhcNMzYxMTIwMDUzMTM1WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDpOYJGMchgbXPN4Pwm4pOS4JRCkHOBRjeFs3Z+vftOhqZZUMXIhb2zvJK5snckS4Xu6mQQnkOQ5MLDm2e4GUpKrhZpUnU5EuZqM2rdbItEeDQKVPosjQpxLhj9lC28fpBfxBrnRFLw9b54jT/q7RMywPEKLOf5RtYOyz6Pkr0qLY0Uo4+IcnVbXT2TOpK5ZXCD1tfTZoaHtpRn+HzsVzVSz9EyultF/BZEucHSqUAcbFv1PcWZXnu3r5V1hB943D8UGGj4DCYEiAM1lMK/1jtS7Ltji/xESJwlfPLOfCd0NlDMujfBSerXsuhuLbN3wyaivE9ieKNDNRPfOoq/UQsfAgMBAAEwDQYJKoZIhvcNAQELBQADggEBACkina/JKt9KqIO2e4qi2pEF7MALflCQQTDR84jdXW94oKhCzp0GgP6e2AfI/aj1xK7a/yW/1cOOwrv1+Fe/z9lg/Z4QH/HXUtQtUooL38eZHrHwj8oJRFN9cuOUgNwVFmtKLCXet9lcEIlkRX1LfMHkkVEPjQ/nTqTxXwN7nZsJEm12vTGLgXXBadqFSMZTrpW3ymVrabYcQNCxBpkv+J5fSLvyqJKojB/RrVGpC8X/wNh6f3S0KbFHFj7uu7JfXzgPSVCzJs2FMlBDXGhpOaPTHeiYhZ1fu+s/QDDq4upvD47lELE9+QXwCzU+Och6tX60Cz/v+Kbrzl9usUZFj9Q='),('56480e8e-3b83-452b-bceb-9f06d6bef5d1','26b02ef4-b967-4c52-97cc-cf6d8b25a15a','client-uris-must-match','true'),('63b50b33-c4f7-4308-943d-366b58ea4a06','6035478b-769e-4dab-9163-9f56365025e8','kid','6f81c494-95dc-474c-86f7-05b1570f680d'),('6bd3326f-b5e4-4a18-b491-be3243c40aad','582dab5e-8afa-4770-a445-3ad711a31e29','privateKey','MIIEpAIBAAKCAQEA6TmCRjHIYG1zzeD8JuKTkuCUQpBzgUY3hbN2fr37ToamWVDFyIW9s7ySubJ3JEuF7upkEJ5DkOTCw5tnuBlKSq4WaVJ1ORLmajNq3WyLRHg0ClT6LI0KcS4Y/ZQtvH6QX8Qa50RS8PW+eI0/6u0TMsDxCizn+UbWDss+j5K9Ki2NFKOPiHJ1W109kzqSuWVwg9bX02aGh7aUZ/h87Fc1Us/RMrpbRfwWRLnB0qlAHGxb9T3FmV57t6+VdYQfeNw/FBho+AwmBIgDNZTCv9Y7Uuy7Y4v8REicJXzyznwndDZQzLo3wUnq17Lobi2zd8MmorxPYnijQzUT3zqKv1ELHwIDAQABAoIBADpXtxWtPXWV29rcVee6VXVwNdaDAUoNETWio9ln2DaYK4P7V0bm4gJVAZVvpitPs0UFoJuho8Ba4bgCJ8ufk/yjmRqm1Ik/B6H4k9qpXRt3QHl3MZA0hjCy+fBxgZF+TcqPKbXB20fJCelpWFyCCwPuzT2g5zTuOf1AbbmH2Udz3GP2PjwKihkCSi+fErGaf/cWYHa2yxMeFgn9W8/fsWpZ54jMzbkskLF2FvCQarvuXoMPvTTbErLzZnPIzFmeAWKrvmZ10+9KPAG/8mYKfIyKSXdAhp95btxaRvTllSj9lP82srQzW6CldXarNcKpL97iLX26u0HIH0j17dcUCSUCgYEA+vUD7+XHlDIViEf0wA4dhud72hIoNgbrkUeW/cXXOhGFTsQVH77t+ar+5lxn1ydzP87f5ECXzosYm1fABm40MXdxcR2xcKnMlOjKnUMvHdssDdhQKYIg+L+Vq/HKZVEVfzThnnzoVM2+1NrBnCCIFjQU1ZZPsomvIO4CEVlpr1UCgYEA7elGAY13QxMFz1NbddvNLXjfcdHWkF6r95f4STRrrW3h6gzT7cXmpZslflzqJBThdkHcXYYGIos9DUHjK2f7UfC8qAKjL+IoiTZv/67nVJKa7baMv/s8DLV7q0eGExOOZ6oK1Vrto7+v6lGuLsfmyiHn37vOu5Qwjq9WbUfcyKMCgYEAj1ImsXcVB/mienY9vQFSs5y4Cs6b0F8bYZj1DnFSfYNMErPBLKQp3JBfisfzNdj95M8M5ppNGFQv9Wej7wg5HpcMXoGKuMEAaXqZXD7mRbLJ8g47mbkLg4RGwjAQWtR35nIY+B51wRjPh1h3gebCUYvk6iYx1dD0B2ZmH+pkhRECgYEAvDe48rGAkMgT6JoB2ZQzFq5x2BIytbSwSAkqnH+kUGiGOiw73fibKJk9aGMJudHrLSudsz+8ysdtXXeqyURSR9k055ZulAtQFn3CzX0J9palizrIz3lrYIKTfEXxhFYMa2bTe0ecide0zKQiMVBk/bUlRJPIUg5C/B8rOPmJahECgYAMchA7FNdgueih04mGVB2zN52C14nFPL10FpF8GOLr9YHZrlxIXLYymT0bLUTAamiKHJDBf5ptCBxNVsZeL3fhFJ5yzr+sQWSKa3uvnaotFUf94uvgSNdPotHxfFT+1IDNLVSGlA0gTgRVVz4F6Fge9aNPAh33QSfduBgF++oLdQ=='),('71a4b5f5-2550-4e2a-b252-0466d7d874ed','6ca096dd-c4b7-4408-b9bc-c31b80062251','allowed-protocol-mapper-types','oidc-address-mapper'),('71a4f546-18ff-4b7a-b434-669fcec34f84','582dab5e-8afa-4770-a445-3ad711a31e29','priority','100'),('7e4d31e0-de34-4fa3-a966-0cd4070c2679','6ca096dd-c4b7-4408-b9bc-c31b80062251','allowed-protocol-mapper-types','saml-user-property-mapper'),('7ec4ea00-e14f-4943-8f6d-10721bf73a04','30280ea0-72d1-4637-aee0-ac1d3ca05e60','allow-default-scopes','true'),('86c13793-3b8d-4fb3-8566-4e8c3334c56b','e9f81052-3a48-4386-91c0-71ccd4449c2f','secret','_44oNSZfGSyq0tVrH2caRw'),('961a3a51-e18c-4f47-9cf8-b89faaae470a','7e204bec-e7b4-4d11-b5b0-12f9e2c9d182','priority','100'),('9863bb3b-93fd-4173-84ea-b17ae56e0a9c','7e204bec-e7b4-4d11-b5b0-12f9e2c9d182','keyUse','SIG'),('9d8f278e-b8fb-4a70-a676-459f2eddd0ce','1f99d98d-88e9-4a1e-9a09-1954d332f0d8','allowed-protocol-mapper-types','saml-user-attribute-mapper'),('a282453d-db49-4445-a8dc-d00de34a87bc','6035478b-769e-4dab-9163-9f56365025e8','secret','JKfaq7jNEUe0PjhBJEhR3MhF3dhMbv55sQW9K3JbWFiT8Xkf_fUbh2a8dSQpgoxJth8fWdq6WFnam3sIG85yyg'),('acd0d7d8-6957-4302-ae58-abbf34553954','6ca096dd-c4b7-4408-b9bc-c31b80062251','allowed-protocol-mapper-types','oidc-usermodel-attribute-mapper'),('b3012f1c-8ef7-46b6-b891-b065c366bef7','1f99d98d-88e9-4a1e-9a09-1954d332f0d8','allowed-protocol-mapper-types','oidc-usermodel-property-mapper'),('b34b1146-82dd-4392-a351-9aa8cd86d97c','6ca096dd-c4b7-4408-b9bc-c31b80062251','allowed-protocol-mapper-types','oidc-usermodel-property-mapper'),('c11ddb88-618f-4f9a-89ff-f5e6279a683d','1f99d98d-88e9-4a1e-9a09-1954d332f0d8','allowed-protocol-mapper-types','oidc-full-name-mapper'),('da296b34-4aaa-4f6b-adb7-01e5e1af328b','26b02ef4-b967-4c52-97cc-cf6d8b25a15a','host-sending-registration-request-must-match','true'),('da7b97f2-ff16-4b4a-bb3f-8cb8ce831109','1f99d98d-88e9-4a1e-9a09-1954d332f0d8','allowed-protocol-mapper-types','oidc-address-mapper'),('dcf8bd08-9f87-4e45-a3d6-eacbe0454de3','1f99d98d-88e9-4a1e-9a09-1954d332f0d8','allowed-protocol-mapper-types','oidc-sha256-pairwise-sub-mapper'),('e0056668-c0ca-41fd-81ca-0e4d29fe02a3','6035478b-769e-4dab-9163-9f56365025e8','priority','100'),('e467b0b9-79c9-4c46-9b45-6fc4ac629789','1f99d98d-88e9-4a1e-9a09-1954d332f0d8','allowed-protocol-mapper-types','saml-role-list-mapper'),('e56b635a-17b7-4230-84a5-c7cc6f356ca0','6ca096dd-c4b7-4408-b9bc-c31b80062251','allowed-protocol-mapper-types','saml-role-list-mapper'),('f97e9f9b-ae4f-432e-9654-2a1559f133ce','6ca096dd-c4b7-4408-b9bc-c31b80062251','allowed-protocol-mapper-types','saml-user-attribute-mapper'),('fa84e4c4-399c-40fb-9f9a-72819610c634','b3484fcc-2915-4b69-b757-d6a5d1d28882','max-clients','200');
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
INSERT INTO `COMPOSITE_ROLE` VALUES ('47781a96-0b2b-496c-91c6-f00fb10542ff','005d0a5e-06fa-4629-a1f4-83e0f7ac46a1'),('ad4b57d8-0539-431e-a85b-f2feb10ee26d','8b3fe13f-c6c0-4dd9-a411-4b8c44339aaf'),('c0f6e2de-2dd4-438f-96a2-d7fba4d3c076','0ca1f652-c0d1-4f45-8ad4-2528dd729ad5'),('c0f6e2de-2dd4-438f-96a2-d7fba4d3c076','72b85bea-f932-40c9-aea6-67a4d79244ad'),('dd57a3e3-d5d8-4383-b955-4973b90f1ec2','0924e8bc-5193-415c-a985-9ad72e246412'),('dd57a3e3-d5d8-4383-b955-4973b90f1ec2','0ca1f652-c0d1-4f45-8ad4-2528dd729ad5'),('dd57a3e3-d5d8-4383-b955-4973b90f1ec2','0e1ad29a-a320-41b5-91e6-07447020885f'),('dd57a3e3-d5d8-4383-b955-4973b90f1ec2','10450bab-09f7-423e-a727-e38f3d70bf64'),('dd57a3e3-d5d8-4383-b955-4973b90f1ec2','20346188-fbc0-4f9c-b1e2-0482836d21f4'),('dd57a3e3-d5d8-4383-b955-4973b90f1ec2','3b6bebc6-b842-4d44-bc20-a2d19da8db39'),('dd57a3e3-d5d8-4383-b955-4973b90f1ec2','592b9a99-6cc9-4cd3-826f-d52b04f6b647'),('dd57a3e3-d5d8-4383-b955-4973b90f1ec2','62662413-c1ce-4443-a5b1-5869ee43348d'),('dd57a3e3-d5d8-4383-b955-4973b90f1ec2','63225b3d-612d-42af-9e91-2e843fb98178'),('dd57a3e3-d5d8-4383-b955-4973b90f1ec2','6d10dc20-b87d-47cd-a7d9-d29069670870'),('dd57a3e3-d5d8-4383-b955-4973b90f1ec2','72b85bea-f932-40c9-aea6-67a4d79244ad'),('dd57a3e3-d5d8-4383-b955-4973b90f1ec2','7d1d8abf-0438-4684-8b5b-6985c6bdb1ed'),('dd57a3e3-d5d8-4383-b955-4973b90f1ec2','7fd37567-3576-47b3-a82b-d3489ded905f'),('dd57a3e3-d5d8-4383-b955-4973b90f1ec2','813b46fb-a5c8-4018-9f52-0b7f6a22b87d'),('dd57a3e3-d5d8-4383-b955-4973b90f1ec2','8b3fe13f-c6c0-4dd9-a411-4b8c44339aaf'),('dd57a3e3-d5d8-4383-b955-4973b90f1ec2','9226aa16-0ff6-4e29-9d18-557d8eed3d61'),('dd57a3e3-d5d8-4383-b955-4973b90f1ec2','ad4b57d8-0539-431e-a85b-f2feb10ee26d'),('dd57a3e3-d5d8-4383-b955-4973b90f1ec2','c0f6e2de-2dd4-438f-96a2-d7fba4d3c076'),('dd57a3e3-d5d8-4383-b955-4973b90f1ec2','da6bfd4a-6399-41f6-bd6a-a585cf7e5d27'),('e7d4951d-8085-4cd6-96bb-73f4cd1df968','14eea5a5-190e-4cee-b863-0de2cc68f00e'),('f006b845-0106-45fe-a25d-d61d9d99b0d8','2bd98601-b548-4017-81dc-f6e307842e9a'),('f006b845-0106-45fe-a25d-d61d9d99b0d8','70bc3420-b0d9-433f-bfe6-8f8ec373978d'),('f006b845-0106-45fe-a25d-d61d9d99b0d8','e7d4951d-8085-4cd6-96bb-73f4cd1df968'),('f006b845-0106-45fe-a25d-d61d9d99b0d8','ed9edd1e-8b34-4866-bb01-ceee46e50fc2');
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
INSERT INTO `DATABASECHANGELOG` VALUES ('1.0.0.Final-KEYCLOAK-5461','sthorger@redhat.com','META-INF/jpa-changelog-1.0.0.Final.xml','2026-11-20 05:31:12',1,'EXECUTED','9:6f1016664e21e16d26517a4418f5e3df','createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.0.0.Final-KEYCLOAK-5461','sthorger@redhat.com','META-INF/db2-jpa-changelog-1.0.0.Final.xml','2026-11-20 05:31:12',2,'MARK_RAN','9:828775b1596a07d1200ba1d49e5e3941','createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.1.0.Beta1','sthorger@redhat.com','META-INF/jpa-changelog-1.1.0.Beta1.xml','2026-11-20 05:31:12',3,'EXECUTED','9:5f090e44a7d595883c1fb61f4b41fd38','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=CLIENT_ATTRIBUTES; createTable tableName=CLIENT_SESSION_NOTE; createTable tableName=APP_NODE_REGISTRATIONS; addColumn table...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.1.0.Final','sthorger@redhat.com','META-INF/jpa-changelog-1.1.0.Final.xml','2026-11-20 05:31:12',4,'EXECUTED','9:c07e577387a3d2c04d1adc9aaad8730e','renameColumn newColumnName=EVENT_TIME, oldColumnName=TIME, tableName=EVENT_ENTITY','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.2.0.Beta1','psilva@redhat.com','META-INF/jpa-changelog-1.2.0.Beta1.xml','2026-11-20 05:31:15',5,'EXECUTED','9:b68ce996c655922dbcd2fe6b6ae72686','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.2.0.Beta1','psilva@redhat.com','META-INF/db2-jpa-changelog-1.2.0.Beta1.xml','2026-11-20 05:31:15',6,'MARK_RAN','9:543b5c9989f024fe35c6f6c5a97de88e','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.2.0.RC1','bburke@redhat.com','META-INF/jpa-changelog-1.2.0.CR1.xml','2026-11-20 05:31:16',7,'EXECUTED','9:765afebbe21cf5bbca048e632df38336','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.2.0.RC1','bburke@redhat.com','META-INF/db2-jpa-changelog-1.2.0.CR1.xml','2026-11-20 05:31:16',8,'MARK_RAN','9:db4a145ba11a6fdaefb397f6dbf829a1','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.2.0.Final','keycloak','META-INF/jpa-changelog-1.2.0.Final.xml','2026-11-20 05:31:16',9,'EXECUTED','9:9d05c7be10cdb873f8bcb41bc3a8ab23','update tableName=CLIENT; update tableName=CLIENT; update tableName=CLIENT','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.3.0','bburke@redhat.com','META-INF/jpa-changelog-1.3.0.xml','2026-11-20 05:31:17',10,'EXECUTED','9:18593702353128d53111f9b1ff0b82b8','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=ADMI...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.4.0','bburke@redhat.com','META-INF/jpa-changelog-1.4.0.xml','2026-11-20 05:31:18',11,'EXECUTED','9:6122efe5f090e41a85c0f1c9e52cbb62','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.4.0','bburke@redhat.com','META-INF/db2-jpa-changelog-1.4.0.xml','2026-11-20 05:31:18',12,'MARK_RAN','9:e1ff28bf7568451453f844c5d54bb0b5','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.5.0','bburke@redhat.com','META-INF/jpa-changelog-1.5.0.xml','2026-11-20 05:31:19',13,'EXECUTED','9:7af32cd8957fbc069f796b61217483fd','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.6.1_from15','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-20 05:31:19',14,'EXECUTED','9:6005e15e84714cd83226bf7879f54190','addColumn tableName=REALM; addColumn tableName=KEYCLOAK_ROLE; addColumn tableName=CLIENT; createTable tableName=OFFLINE_USER_SESSION; createTable tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_US_SES_PK2, tableName=...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.6.1_from16-pre','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-20 05:31:19',15,'MARK_RAN','9:bf656f5a2b055d07f314431cae76f06c','delete tableName=OFFLINE_CLIENT_SESSION; delete tableName=OFFLINE_USER_SESSION','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.6.1_from16','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-20 05:31:19',16,'MARK_RAN','9:f8dadc9284440469dcf71e25ca6ab99b','dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_US_SES_PK, tableName=OFFLINE_USER_SESSION; dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_CL_SES_PK, tableName=OFFLINE_CLIENT_SESSION; addColumn tableName=OFFLINE_USER_SESSION; update tableName=OF...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.6.1','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-20 05:31:19',17,'EXECUTED','9:d41d8cd98f00b204e9800998ecf8427e','empty','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.7.0','bburke@redhat.com','META-INF/jpa-changelog-1.7.0.xml','2026-11-20 05:31:20',18,'EXECUTED','9:3368ff0be4c2855ee2dd9ca813b38d8e','createTable tableName=KEYCLOAK_GROUP; createTable tableName=GROUP_ROLE_MAPPING; createTable tableName=GROUP_ATTRIBUTE; createTable tableName=USER_GROUP_MEMBERSHIP; createTable tableName=REALM_DEFAULT_GROUPS; addColumn tableName=IDENTITY_PROVIDER; ...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.8.0','mposolda@redhat.com','META-INF/jpa-changelog-1.8.0.xml','2026-11-20 05:31:21',19,'EXECUTED','9:8ac2fb5dd030b24c0570a763ed75ed20','addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.8.0-2','keycloak','META-INF/jpa-changelog-1.8.0.xml','2026-11-20 05:31:21',20,'EXECUTED','9:f91ddca9b19743db60e3057679810e6c','dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.8.0','mposolda@redhat.com','META-INF/db2-jpa-changelog-1.8.0.xml','2026-11-20 05:31:21',21,'MARK_RAN','9:831e82914316dc8a57dc09d755f23c51','addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.8.0-2','keycloak','META-INF/db2-jpa-changelog-1.8.0.xml','2026-11-20 05:31:21',22,'MARK_RAN','9:f91ddca9b19743db60e3057679810e6c','dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.9.0','mposolda@redhat.com','META-INF/jpa-changelog-1.9.0.xml','2026-11-20 05:31:21',23,'EXECUTED','9:bc3d0f9e823a69dc21e23e94c7a94bb1','update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=REALM; update tableName=REALM; customChange; dr...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.9.1','keycloak','META-INF/jpa-changelog-1.9.1.xml','2026-11-20 05:31:22',24,'EXECUTED','9:c9999da42f543575ab790e76439a2679','modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=PUBLIC_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.9.1','keycloak','META-INF/db2-jpa-changelog-1.9.1.xml','2026-11-20 05:31:22',25,'MARK_RAN','9:0d6c65c6f58732d81569e77b10ba301d','modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM','',NULL,'4.23.2',NULL,NULL,'5152668829'),('1.9.2','keycloak','META-INF/jpa-changelog-1.9.2.xml','2026-11-20 05:31:22',26,'EXECUTED','9:fc576660fc016ae53d2d4778d84d86d0','createIndex indexName=IDX_USER_EMAIL, tableName=USER_ENTITY; createIndex indexName=IDX_USER_ROLE_MAPPING, tableName=USER_ROLE_MAPPING; createIndex indexName=IDX_USER_GROUP_MAPPING, tableName=USER_GROUP_MEMBERSHIP; createIndex indexName=IDX_USER_CO...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('authz-2.0.0','psilva@redhat.com','META-INF/jpa-changelog-authz-2.0.0.xml','2026-11-20 05:31:23',27,'EXECUTED','9:43ed6b0da89ff77206289e87eaa9c024','createTable tableName=RESOURCE_SERVER; addPrimaryKey constraintName=CONSTRAINT_FARS, tableName=RESOURCE_SERVER; addUniqueConstraint constraintName=UK_AU8TT6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER; createTable tableName=RESOURCE_SERVER_RESOU...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('authz-2.5.1','psilva@redhat.com','META-INF/jpa-changelog-authz-2.5.1.xml','2026-11-20 05:31:23',28,'EXECUTED','9:44bae577f551b3738740281eceb4ea70','update tableName=RESOURCE_SERVER_POLICY','',NULL,'4.23.2',NULL,NULL,'5152668829'),('2.1.0-KEYCLOAK-5461','bburke@redhat.com','META-INF/jpa-changelog-2.1.0.xml','2026-11-20 05:31:23',29,'EXECUTED','9:bd88e1f833df0420b01e114533aee5e8','createTable tableName=BROKER_LINK; createTable tableName=FED_USER_ATTRIBUTE; createTable tableName=FED_USER_CONSENT; createTable tableName=FED_USER_CONSENT_ROLE; createTable tableName=FED_USER_CONSENT_PROT_MAPPER; createTable tableName=FED_USER_CR...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('2.2.0','bburke@redhat.com','META-INF/jpa-changelog-2.2.0.xml','2026-11-20 05:31:24',30,'EXECUTED','9:a7022af5267f019d020edfe316ef4371','addColumn tableName=ADMIN_EVENT_ENTITY; createTable tableName=CREDENTIAL_ATTRIBUTE; createTable tableName=FED_CREDENTIAL_ATTRIBUTE; modifyDataType columnName=VALUE, tableName=CREDENTIAL; addForeignKeyConstraint baseTableName=FED_CREDENTIAL_ATTRIBU...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('2.3.0','bburke@redhat.com','META-INF/jpa-changelog-2.3.0.xml','2026-11-20 05:31:24',31,'EXECUTED','9:fc155c394040654d6a79227e56f5e25a','createTable tableName=FEDERATED_USER; addPrimaryKey constraintName=CONSTR_FEDERATED_USER, tableName=FEDERATED_USER; dropDefaultValue columnName=TOTP, tableName=USER_ENTITY; dropColumn columnName=TOTP, tableName=USER_ENTITY; addColumn tableName=IDE...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('2.4.0','bburke@redhat.com','META-INF/jpa-changelog-2.4.0.xml','2026-11-20 05:31:24',32,'EXECUTED','9:eac4ffb2a14795e5dc7b426063e54d88','customChange','',NULL,'4.23.2',NULL,NULL,'5152668829'),('2.5.0','bburke@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-20 05:31:24',33,'EXECUTED','9:54937c05672568c4c64fc9524c1e9462','customChange; modifyDataType columnName=USER_ID, tableName=OFFLINE_USER_SESSION','',NULL,'4.23.2',NULL,NULL,'5152668829'),('2.5.0-unicode-oracle','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-20 05:31:24',34,'MARK_RAN','9:3a32bace77c84d7678d035a7f5a8084e','modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('2.5.0-unicode-other-dbs','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-20 05:31:25',35,'EXECUTED','9:33d72168746f81f98ae3a1e8e0ca3554','modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('2.5.0-duplicate-email-support','slawomir@dabek.name','META-INF/jpa-changelog-2.5.0.xml','2026-11-20 05:31:25',36,'EXECUTED','9:61b6d3d7a4c0e0024b0c839da283da0c','addColumn tableName=REALM','',NULL,'4.23.2',NULL,NULL,'5152668829'),('2.5.0-unique-group-names','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-20 05:31:25',37,'EXECUTED','9:8dcac7bdf7378e7d823cdfddebf72fda','addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.23.2',NULL,NULL,'5152668829'),('2.5.1','bburke@redhat.com','META-INF/jpa-changelog-2.5.1.xml','2026-11-20 05:31:25',38,'EXECUTED','9:a2b870802540cb3faa72098db5388af3','addColumn tableName=FED_USER_CONSENT','',NULL,'4.23.2',NULL,NULL,'5152668829'),('3.0.0','bburke@redhat.com','META-INF/jpa-changelog-3.0.0.xml','2026-11-20 05:31:25',39,'EXECUTED','9:132a67499ba24bcc54fb5cbdcfe7e4c0','addColumn tableName=IDENTITY_PROVIDER','',NULL,'4.23.2',NULL,NULL,'5152668829'),('3.2.0-fix','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-20 05:31:25',40,'MARK_RAN','9:938f894c032f5430f2b0fafb1a243462','addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS','',NULL,'4.23.2',NULL,NULL,'5152668829'),('3.2.0-fix-with-keycloak-5416','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-20 05:31:25',41,'MARK_RAN','9:845c332ff1874dc5d35974b0babf3006','dropIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS; addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS; createIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS','',NULL,'4.23.2',NULL,NULL,'5152668829'),('3.2.0-fix-offline-sessions','hmlnarik','META-INF/jpa-changelog-3.2.0.xml','2026-11-20 05:31:25',42,'EXECUTED','9:fc86359c079781adc577c5a217e4d04c','customChange','',NULL,'4.23.2',NULL,NULL,'5152668829'),('3.2.0-fixed','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-20 05:31:26',43,'EXECUTED','9:59a64800e3c0d09b825f8a3b444fa8f4','addColumn tableName=REALM; dropPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_PK2, tableName=OFFLINE_CLIENT_SESSION; dropColumn columnName=CLIENT_SESSION_ID, tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_P...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('3.3.0','keycloak','META-INF/jpa-changelog-3.3.0.xml','2026-11-20 05:31:26',44,'EXECUTED','9:d48d6da5c6ccf667807f633fe489ce88','addColumn tableName=USER_ENTITY','',NULL,'4.23.2',NULL,NULL,'5152668829'),('authz-3.4.0.CR1-resource-server-pk-change-part1','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-20 05:31:27',45,'EXECUTED','9:dde36f7973e80d71fceee683bc5d2951','addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_RESOURCE; addColumn tableName=RESOURCE_SERVER_SCOPE','',NULL,'4.23.2',NULL,NULL,'5152668829'),('authz-3.4.0.CR1-resource-server-pk-change-part2-KEYCLOAK-6095','hmlnarik@redhat.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-20 05:31:27',46,'EXECUTED','9:b855e9b0a406b34fa323235a0cf4f640','customChange','',NULL,'4.23.2',NULL,NULL,'5152668829'),('authz-3.4.0.CR1-resource-server-pk-change-part3-fixed','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-20 05:31:27',47,'MARK_RAN','9:51abbacd7b416c50c4421a8cabf7927e','dropIndex indexName=IDX_RES_SERV_POL_RES_SERV, tableName=RESOURCE_SERVER_POLICY; dropIndex indexName=IDX_RES_SRV_RES_RES_SRV, tableName=RESOURCE_SERVER_RESOURCE; dropIndex indexName=IDX_RES_SRV_SCOPE_RES_SRV, tableName=RESOURCE_SERVER_SCOPE','',NULL,'4.23.2',NULL,NULL,'5152668829'),('authz-3.4.0.CR1-resource-server-pk-change-part3-fixed-nodropindex','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-20 05:31:27',48,'EXECUTED','9:bdc99e567b3398bac83263d375aad143','addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_POLICY; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_RESOURCE; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, ...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('authn-3.4.0.CR1-refresh-token-max-reuse','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-20 05:31:27',49,'EXECUTED','9:d198654156881c46bfba39abd7769e69','addColumn tableName=REALM','',NULL,'4.23.2',NULL,NULL,'5152668829'),('3.4.0','keycloak','META-INF/jpa-changelog-3.4.0.xml','2026-11-20 05:31:28',50,'EXECUTED','9:cfdd8736332ccdd72c5256ccb42335db','addPrimaryKey constraintName=CONSTRAINT_REALM_DEFAULT_ROLES, tableName=REALM_DEFAULT_ROLES; addPrimaryKey constraintName=CONSTRAINT_COMPOSITE_ROLE, tableName=COMPOSITE_ROLE; addPrimaryKey constraintName=CONSTR_REALM_DEFAULT_GROUPS, tableName=REALM...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('3.4.0-KEYCLOAK-5230','hmlnarik@redhat.com','META-INF/jpa-changelog-3.4.0.xml','2026-11-20 05:31:28',51,'EXECUTED','9:7c84de3d9bd84d7f077607c1a4dcb714','createIndex indexName=IDX_FU_ATTRIBUTE, tableName=FED_USER_ATTRIBUTE; createIndex indexName=IDX_FU_CONSENT, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CONSENT_RU, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CREDENTIAL, t...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('3.4.1','psilva@redhat.com','META-INF/jpa-changelog-3.4.1.xml','2026-11-20 05:31:28',52,'EXECUTED','9:5a6bb36cbefb6a9d6928452c0852af2d','modifyDataType columnName=VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.23.2',NULL,NULL,'5152668829'),('3.4.2','keycloak','META-INF/jpa-changelog-3.4.2.xml','2026-11-20 05:31:28',53,'EXECUTED','9:8f23e334dbc59f82e0a328373ca6ced0','update tableName=REALM','',NULL,'4.23.2',NULL,NULL,'5152668829'),('3.4.2-KEYCLOAK-5172','mkanis@redhat.com','META-INF/jpa-changelog-3.4.2.xml','2026-11-20 05:31:28',54,'EXECUTED','9:9156214268f09d970cdf0e1564d866af','update tableName=CLIENT','',NULL,'4.23.2',NULL,NULL,'5152668829'),('4.0.0-KEYCLOAK-6335','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-20 05:31:28',55,'EXECUTED','9:db806613b1ed154826c02610b7dbdf74','createTable tableName=CLIENT_AUTH_FLOW_BINDINGS; addPrimaryKey constraintName=C_CLI_FLOW_BIND, tableName=CLIENT_AUTH_FLOW_BINDINGS','',NULL,'4.23.2',NULL,NULL,'5152668829'),('4.0.0-CLEANUP-UNUSED-TABLE','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-20 05:31:28',56,'EXECUTED','9:229a041fb72d5beac76bb94a5fa709de','dropTable tableName=CLIENT_IDENTITY_PROV_MAPPING','',NULL,'4.23.2',NULL,NULL,'5152668829'),('4.0.0-KEYCLOAK-6228','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-20 05:31:28',57,'EXECUTED','9:079899dade9c1e683f26b2aa9ca6ff04','dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; dropNotNullConstraint columnName=CLIENT_ID, tableName=USER_CONSENT; addColumn tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHO...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('4.0.0-KEYCLOAK-5579-fixed','mposolda@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-20 05:31:31',58,'EXECUTED','9:139b79bcbbfe903bb1c2d2a4dbf001d9','dropForeignKeyConstraint baseTableName=CLIENT_TEMPLATE_ATTRIBUTES, constraintName=FK_CL_TEMPL_ATTR_TEMPL; renameTable newTableName=CLIENT_SCOPE_ATTRIBUTES, oldTableName=CLIENT_TEMPLATE_ATTRIBUTES; renameColumn newColumnName=SCOPE_ID, oldColumnName...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('authz-4.0.0.CR1','psilva@redhat.com','META-INF/jpa-changelog-authz-4.0.0.CR1.xml','2026-11-20 05:31:31',59,'EXECUTED','9:b55738ad889860c625ba2bf483495a04','createTable tableName=RESOURCE_SERVER_PERM_TICKET; addPrimaryKey constraintName=CONSTRAINT_FAPMT, tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRHO213XCX4WNKOG82SSPMT...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('authz-4.0.0.Beta3','psilva@redhat.com','META-INF/jpa-changelog-authz-4.0.0.Beta3.xml','2026-11-20 05:31:31',60,'EXECUTED','9:e0057eac39aa8fc8e09ac6cfa4ae15fe','addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRPO2128CX4WNKOG82SSRFY, referencedTableName=RESOURCE_SERVER_POLICY','',NULL,'4.23.2',NULL,NULL,'5152668829'),('authz-4.2.0.Final','mhajas@redhat.com','META-INF/jpa-changelog-authz-4.2.0.Final.xml','2026-11-20 05:31:31',61,'EXECUTED','9:42a33806f3a0443fe0e7feeec821326c','createTable tableName=RESOURCE_URIS; addForeignKeyConstraint baseTableName=RESOURCE_URIS, constraintName=FK_RESOURCE_SERVER_URIS, referencedTableName=RESOURCE_SERVER_RESOURCE; customChange; dropColumn columnName=URI, tableName=RESOURCE_SERVER_RESO...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('authz-4.2.0.Final-KEYCLOAK-9944','hmlnarik@redhat.com','META-INF/jpa-changelog-authz-4.2.0.Final.xml','2026-11-20 05:31:31',62,'EXECUTED','9:9968206fca46eecc1f51db9c024bfe56','addPrimaryKey constraintName=CONSTRAINT_RESOUR_URIS_PK, tableName=RESOURCE_URIS','',NULL,'4.23.2',NULL,NULL,'5152668829'),('4.2.0-KEYCLOAK-6313','wadahiro@gmail.com','META-INF/jpa-changelog-4.2.0.xml','2026-11-20 05:31:31',63,'EXECUTED','9:92143a6daea0a3f3b8f598c97ce55c3d','addColumn tableName=REQUIRED_ACTION_PROVIDER','',NULL,'4.23.2',NULL,NULL,'5152668829'),('4.3.0-KEYCLOAK-7984','wadahiro@gmail.com','META-INF/jpa-changelog-4.3.0.xml','2026-11-20 05:31:31',64,'EXECUTED','9:82bab26a27195d889fb0429003b18f40','update tableName=REQUIRED_ACTION_PROVIDER','',NULL,'4.23.2',NULL,NULL,'5152668829'),('4.6.0-KEYCLOAK-7950','psilva@redhat.com','META-INF/jpa-changelog-4.6.0.xml','2026-11-20 05:31:31',65,'EXECUTED','9:e590c88ddc0b38b0ae4249bbfcb5abc3','update tableName=RESOURCE_SERVER_RESOURCE','',NULL,'4.23.2',NULL,NULL,'5152668829'),('4.6.0-KEYCLOAK-8377','keycloak','META-INF/jpa-changelog-4.6.0.xml','2026-11-20 05:31:31',66,'EXECUTED','9:5c1f475536118dbdc38d5d7977950cc0','createTable tableName=ROLE_ATTRIBUTE; addPrimaryKey constraintName=CONSTRAINT_ROLE_ATTRIBUTE_PK, tableName=ROLE_ATTRIBUTE; addForeignKeyConstraint baseTableName=ROLE_ATTRIBUTE, constraintName=FK_ROLE_ATTRIBUTE_ID, referencedTableName=KEYCLOAK_ROLE...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('4.6.0-KEYCLOAK-8555','gideonray@gmail.com','META-INF/jpa-changelog-4.6.0.xml','2026-11-20 05:31:31',67,'EXECUTED','9:e7c9f5f9c4d67ccbbcc215440c718a17','createIndex indexName=IDX_COMPONENT_PROVIDER_TYPE, tableName=COMPONENT','',NULL,'4.23.2',NULL,NULL,'5152668829'),('4.7.0-KEYCLOAK-1267','sguilhen@redhat.com','META-INF/jpa-changelog-4.7.0.xml','2026-11-20 05:31:31',68,'EXECUTED','9:88e0bfdda924690d6f4e430c53447dd5','addColumn tableName=REALM','',NULL,'4.23.2',NULL,NULL,'5152668829'),('4.7.0-KEYCLOAK-7275','keycloak','META-INF/jpa-changelog-4.7.0.xml','2026-11-20 05:31:31',69,'EXECUTED','9:f53177f137e1c46b6a88c59ec1cb5218','renameColumn newColumnName=CREATED_ON, oldColumnName=LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION; addNotNullConstraint columnName=CREATED_ON, tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_USER_SESSION; customChange; createIn...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('4.8.0-KEYCLOAK-8835','sguilhen@redhat.com','META-INF/jpa-changelog-4.8.0.xml','2026-11-20 05:31:32',70,'EXECUTED','9:a74d33da4dc42a37ec27121580d1459f','addNotNullConstraint columnName=SSO_MAX_LIFESPAN_REMEMBER_ME, tableName=REALM; addNotNullConstraint columnName=SSO_IDLE_TIMEOUT_REMEMBER_ME, tableName=REALM','',NULL,'4.23.2',NULL,NULL,'5152668829'),('authz-7.0.0-KEYCLOAK-10443','psilva@redhat.com','META-INF/jpa-changelog-authz-7.0.0.xml','2026-11-20 05:31:32',71,'EXECUTED','9:fd4ade7b90c3b67fae0bfcfcb42dfb5f','addColumn tableName=RESOURCE_SERVER','',NULL,'4.23.2',NULL,NULL,'5152668829'),('8.0.0-adding-credential-columns','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-20 05:31:32',72,'EXECUTED','9:aa072ad090bbba210d8f18781b8cebf4','addColumn tableName=CREDENTIAL; addColumn tableName=FED_USER_CREDENTIAL','',NULL,'4.23.2',NULL,NULL,'5152668829'),('8.0.0-updating-credential-data-not-oracle-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-20 05:31:32',73,'EXECUTED','9:1ae6be29bab7c2aa376f6983b932be37','update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL','',NULL,'4.23.2',NULL,NULL,'5152668829'),('8.0.0-updating-credential-data-oracle-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-20 05:31:32',74,'MARK_RAN','9:14706f286953fc9a25286dbd8fb30d97','update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL','',NULL,'4.23.2',NULL,NULL,'5152668829'),('8.0.0-credential-cleanup-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-20 05:31:32',75,'EXECUTED','9:2b9cc12779be32c5b40e2e67711a218b','dropDefaultValue columnName=COUNTER, tableName=CREDENTIAL; dropDefaultValue columnName=DIGITS, tableName=CREDENTIAL; dropDefaultValue columnName=PERIOD, tableName=CREDENTIAL; dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; dropColumn ...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('8.0.0-resource-tag-support','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-20 05:31:32',76,'EXECUTED','9:91fa186ce7a5af127a2d7a91ee083cc5','addColumn tableName=MIGRATION_MODEL; createIndex indexName=IDX_UPDATE_TIME, tableName=MIGRATION_MODEL','',NULL,'4.23.2',NULL,NULL,'5152668829'),('9.0.0-always-display-client','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-20 05:31:32',77,'EXECUTED','9:6335e5c94e83a2639ccd68dd24e2e5ad','addColumn tableName=CLIENT','',NULL,'4.23.2',NULL,NULL,'5152668829'),('9.0.0-drop-constraints-for-column-increase','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-20 05:31:32',78,'MARK_RAN','9:6bdb5658951e028bfe16fa0a8228b530','dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5PMT, tableName=RESOURCE_SERVER_PERM_TICKET; dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER_RESOURCE; dropPrimaryKey constraintName=CONSTRAINT_O...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('9.0.0-increase-column-size-federated-fk','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-20 05:31:32',79,'EXECUTED','9:d5bc15a64117ccad481ce8792d4c608f','modifyDataType columnName=CLIENT_ID, tableName=FED_USER_CONSENT; modifyDataType columnName=CLIENT_REALM_CONSTRAINT, tableName=KEYCLOAK_ROLE; modifyDataType columnName=OWNER, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=CLIENT_ID, ta...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('9.0.0-recreate-constraints-after-column-increase','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-20 05:31:32',80,'MARK_RAN','9:077cba51999515f4d3e7ad5619ab592c','addNotNullConstraint columnName=CLIENT_ID, tableName=OFFLINE_CLIENT_SESSION; addNotNullConstraint columnName=OWNER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNullConstraint columnName=REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNull...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('9.0.1-add-index-to-client.client_id','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-20 05:31:32',81,'EXECUTED','9:be969f08a163bf47c6b9e9ead8ac2afb','createIndex indexName=IDX_CLIENT_ID, tableName=CLIENT','',NULL,'4.23.2',NULL,NULL,'5152668829'),('9.0.1-KEYCLOAK-12579-drop-constraints','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-20 05:31:32',82,'MARK_RAN','9:6d3bb4408ba5a72f39bd8a0b301ec6e3','dropUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.23.2',NULL,NULL,'5152668829'),('9.0.1-KEYCLOAK-12579-add-not-null-constraint','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-20 05:31:32',83,'EXECUTED','9:966bda61e46bebf3cc39518fbed52fa7','addNotNullConstraint columnName=PARENT_GROUP, tableName=KEYCLOAK_GROUP','',NULL,'4.23.2',NULL,NULL,'5152668829'),('9.0.1-KEYCLOAK-12579-recreate-constraints','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-20 05:31:32',84,'MARK_RAN','9:8dcac7bdf7378e7d823cdfddebf72fda','addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.23.2',NULL,NULL,'5152668829'),('9.0.1-add-index-to-events','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-20 05:31:32',85,'EXECUTED','9:7d93d602352a30c0c317e6a609b56599','createIndex indexName=IDX_EVENT_TIME, tableName=EVENT_ENTITY','',NULL,'4.23.2',NULL,NULL,'5152668829'),('map-remove-ri','keycloak','META-INF/jpa-changelog-11.0.0.xml','2026-11-20 05:31:32',86,'EXECUTED','9:71c5969e6cdd8d7b6f47cebc86d37627','dropForeignKeyConstraint baseTableName=REALM, constraintName=FK_TRAF444KK6QRKMS7N56AIWQ5Y; dropForeignKeyConstraint baseTableName=KEYCLOAK_ROLE, constraintName=FK_KJHO5LE2C0RAL09FL8CM9WFW9','',NULL,'4.23.2',NULL,NULL,'5152668829'),('map-remove-ri','keycloak','META-INF/jpa-changelog-12.0.0.xml','2026-11-20 05:31:32',87,'EXECUTED','9:a9ba7d47f065f041b7da856a81762021','dropForeignKeyConstraint baseTableName=REALM_DEFAULT_GROUPS, constraintName=FK_DEF_GROUPS_GROUP; dropForeignKeyConstraint baseTableName=REALM_DEFAULT_ROLES, constraintName=FK_H4WPD7W4HSOOLNI3H0SW7BTJE; dropForeignKeyConstraint baseTableName=CLIENT...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('12.1.0-add-realm-localization-table','keycloak','META-INF/jpa-changelog-12.0.0.xml','2026-11-20 05:31:32',88,'EXECUTED','9:fffabce2bc01e1a8f5110d5278500065','createTable tableName=REALM_LOCALIZATIONS; addPrimaryKey tableName=REALM_LOCALIZATIONS','',NULL,'4.23.2',NULL,NULL,'5152668829'),('default-roles','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:31:32',89,'EXECUTED','9:fa8a5b5445e3857f4b010bafb5009957','addColumn tableName=REALM; customChange','',NULL,'4.23.2',NULL,NULL,'5152668829'),('default-roles-cleanup','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:31:32',90,'EXECUTED','9:67ac3241df9a8582d591c5ed87125f39','dropTable tableName=REALM_DEFAULT_ROLES; dropTable tableName=CLIENT_DEFAULT_ROLES','',NULL,'4.23.2',NULL,NULL,'5152668829'),('13.0.0-KEYCLOAK-16844','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:31:32',91,'EXECUTED','9:ad1194d66c937e3ffc82386c050ba089','createIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION','',NULL,'4.23.2',NULL,NULL,'5152668829'),('map-remove-ri-13.0.0','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:31:32',92,'EXECUTED','9:d9be619d94af5a2f5d07b9f003543b91','dropForeignKeyConstraint baseTableName=DEFAULT_CLIENT_SCOPE, constraintName=FK_R_DEF_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SCOPE_CLIENT, constraintName=FK_C_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SC...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('13.0.0-KEYCLOAK-17992-drop-constraints','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:31:32',93,'MARK_RAN','9:544d201116a0fcc5a5da0925fbbc3bde','dropPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CLSCOPE_CL, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CL_CLSCOPE, tableName=CLIENT_SCOPE_CLIENT','',NULL,'4.23.2',NULL,NULL,'5152668829'),('13.0.0-increase-column-size-federated','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:31:32',94,'EXECUTED','9:43c0c1055b6761b4b3e89de76d612ccf','modifyDataType columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; modifyDataType columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT','',NULL,'4.23.2',NULL,NULL,'5152668829'),('13.0.0-KEYCLOAK-17992-recreate-constraints','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:31:32',95,'MARK_RAN','9:8bd711fd0330f4fe980494ca43ab1139','addNotNullConstraint columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; addNotNullConstraint columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT; addPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; createIndex indexName=...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('json-string-accomodation-fixed','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:31:32',96,'EXECUTED','9:e07d2bc0970c348bb06fb63b1f82ddbf','addColumn tableName=REALM_ATTRIBUTE; update tableName=REALM_ATTRIBUTE; dropColumn columnName=VALUE, tableName=REALM_ATTRIBUTE; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=REALM_ATTRIBUTE','',NULL,'4.23.2',NULL,NULL,'5152668829'),('14.0.0-KEYCLOAK-11019','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:31:32',97,'EXECUTED','9:24fb8611e97f29989bea412aa38d12b7','createIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USER, tableName=OFFLINE_USER_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION','',NULL,'4.23.2',NULL,NULL,'5152668829'),('14.0.0-KEYCLOAK-18286','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:31:32',98,'MARK_RAN','9:259f89014ce2506ee84740cbf7163aa7','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.23.2',NULL,NULL,'5152668829'),('14.0.0-KEYCLOAK-18286-revert','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:31:32',99,'MARK_RAN','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.23.2',NULL,NULL,'5152668829'),('14.0.0-KEYCLOAK-18286-supported-dbs','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:31:32',100,'EXECUTED','9:bd2bd0fc7768cf0845ac96a8786fa735','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.23.2',NULL,NULL,'5152668829'),('14.0.0-KEYCLOAK-18286-unsupported-dbs','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:31:32',101,'MARK_RAN','9:d3d977031d431db16e2c181ce49d73e9','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.23.2',NULL,NULL,'5152668829'),('KEYCLOAK-17267-add-index-to-user-attributes','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:31:32',102,'EXECUTED','9:0b305d8d1277f3a89a0a53a659ad274c','createIndex indexName=IDX_USER_ATTRIBUTE_NAME, tableName=USER_ATTRIBUTE','',NULL,'4.23.2',NULL,NULL,'5152668829'),('KEYCLOAK-18146-add-saml-art-binding-identifier','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:31:32',103,'EXECUTED','9:2c374ad2cdfe20e2905a84c8fac48460','customChange','',NULL,'4.23.2',NULL,NULL,'5152668829'),('15.0.0-KEYCLOAK-18467','keycloak','META-INF/jpa-changelog-15.0.0.xml','2026-11-20 05:31:32',104,'EXECUTED','9:47a760639ac597360a8219f5b768b4de','addColumn tableName=REALM_LOCALIZATIONS; update tableName=REALM_LOCALIZATIONS; dropColumn columnName=TEXTS, tableName=REALM_LOCALIZATIONS; renameColumn newColumnName=TEXTS, oldColumnName=TEXTS_NEW, tableName=REALM_LOCALIZATIONS; addNotNullConstrai...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('17.0.0-9562','keycloak','META-INF/jpa-changelog-17.0.0.xml','2026-11-20 05:31:33',105,'EXECUTED','9:a6272f0576727dd8cad2522335f5d99e','createIndex indexName=IDX_USER_SERVICE_ACCOUNT, tableName=USER_ENTITY','',NULL,'4.23.2',NULL,NULL,'5152668829'),('18.0.0-10625-IDX_ADMIN_EVENT_TIME','keycloak','META-INF/jpa-changelog-18.0.0.xml','2026-11-20 05:31:33',106,'EXECUTED','9:015479dbd691d9cc8669282f4828c41d','createIndex indexName=IDX_ADMIN_EVENT_TIME, tableName=ADMIN_EVENT_ENTITY','',NULL,'4.23.2',NULL,NULL,'5152668829'),('19.0.0-10135','keycloak','META-INF/jpa-changelog-19.0.0.xml','2026-11-20 05:31:33',107,'EXECUTED','9:9518e495fdd22f78ad6425cc30630221','customChange','',NULL,'4.23.2',NULL,NULL,'5152668829'),('20.0.0-12964-supported-dbs','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-20 05:31:33',108,'EXECUTED','9:f2e1331a71e0aa85e5608fe42f7f681c','createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE','',NULL,'4.23.2',NULL,NULL,'5152668829'),('20.0.0-12964-unsupported-dbs','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-20 05:31:33',109,'MARK_RAN','9:1a6fcaa85e20bdeae0a9ce49b41946a5','createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE','',NULL,'4.23.2',NULL,NULL,'5152668829'),('client-attributes-string-accomodation-fixed','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-20 05:31:33',110,'EXECUTED','9:3f332e13e90739ed0c35b0b25b7822ca','addColumn tableName=CLIENT_ATTRIBUTES; update tableName=CLIENT_ATTRIBUTES; dropColumn columnName=VALUE, tableName=CLIENT_ATTRIBUTES; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=CLIENT_ATTRIBUTES','',NULL,'4.23.2',NULL,NULL,'5152668829'),('21.0.2-17277','keycloak','META-INF/jpa-changelog-21.0.2.xml','2026-11-20 05:31:33',111,'EXECUTED','9:7ee1f7a3fb8f5588f171fb9a6ab623c0','customChange','',NULL,'4.23.2',NULL,NULL,'5152668829'),('21.1.0-19404','keycloak','META-INF/jpa-changelog-21.1.0.xml','2026-11-20 05:31:33',112,'EXECUTED','9:3d7e830b52f33676b9d64f7f2b2ea634','modifyDataType columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=LOGIC, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=POLICY_ENFORCE_MODE, tableName=RESOURCE_SERVER','',NULL,'4.23.2',NULL,NULL,'5152668829'),('21.1.0-19404-2','keycloak','META-INF/jpa-changelog-21.1.0.xml','2026-11-20 05:31:33',113,'MARK_RAN','9:627d032e3ef2c06c0e1f73d2ae25c26c','addColumn tableName=RESOURCE_SERVER_POLICY; update tableName=RESOURCE_SERVER_POLICY; dropColumn columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; renameColumn newColumnName=DECISION_STRATEGY, oldColumnName=DECISION_STRATEGY_NEW, tabl...','',NULL,'4.23.2',NULL,NULL,'5152668829'),('22.0.0-17484-updated','keycloak','META-INF/jpa-changelog-22.0.0.xml','2026-11-20 05:31:33',114,'EXECUTED','9:90af0bfd30cafc17b9f4d6eccd92b8b3','customChange','',NULL,'4.23.2',NULL,NULL,'5152668829'),('22.0.5-24031','keycloak','META-INF/jpa-changelog-22.0.0.xml','2026-11-20 05:31:33',115,'MARK_RAN','9:a60d2d7b315ec2d3eba9e2f145f9df28','customChange','',NULL,'4.23.2',NULL,NULL,'5152668829'),('23.0.0-12062','keycloak','META-INF/jpa-changelog-23.0.0.xml','2026-11-20 05:31:33',116,'EXECUTED','9:2168fbe728fec46ae9baf15bf80927b8','addColumn tableName=COMPONENT_CONFIG; update tableName=COMPONENT_CONFIG; dropColumn columnName=VALUE, tableName=COMPONENT_CONFIG; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=COMPONENT_CONFIG','',NULL,'4.23.2',NULL,NULL,'5152668829'),('23.0.0-17258','keycloak','META-INF/jpa-changelog-23.0.0.xml','2026-11-20 05:31:33',117,'EXECUTED','9:36506d679a83bbfda85a27ea1864dca8','addColumn tableName=EVENT_ENTITY','',NULL,'4.23.2',NULL,NULL,'5152668829');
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
  `LOCKED` bit(1) NOT NULL,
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
INSERT INTO `DATABASECHANGELOGLOCK` VALUES (1,_binary '\0',NULL,NULL),(1000,_binary '\0',NULL,NULL),(1001,_binary '\0',NULL,NULL);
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
  `DEFAULT_SCOPE` bit(1) NOT NULL DEFAULT b'0',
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
INSERT INTO `DEFAULT_CLIENT_SCOPE` VALUES ('3f65e48f-2ad8-4366-9557-2858bd7aa368','32a292f6-344d-4da9-9115-327a9a107b6e',_binary ''),('3f65e48f-2ad8-4366-9557-2858bd7aa368','5e74d956-c448-4cb7-8b8c-11eacaf0b049',_binary '\0'),('3f65e48f-2ad8-4366-9557-2858bd7aa368','64ecd339-6050-4274-a82c-67670b5a7253',_binary '\0'),('3f65e48f-2ad8-4366-9557-2858bd7aa368','7193fa07-24bc-4f52-a431-aceee65b2687',_binary '\0'),('3f65e48f-2ad8-4366-9557-2858bd7aa368','8489b6b9-8283-45c0-be15-e9cdd9019452',_binary '\0'),('3f65e48f-2ad8-4366-9557-2858bd7aa368','8cc15cc7-950e-4f81-bd7d-e553a8e5e123',_binary ''),('3f65e48f-2ad8-4366-9557-2858bd7aa368','a5832a2e-2d2b-45a0-bb74-18db72d9c5b2',_binary ''),('3f65e48f-2ad8-4366-9557-2858bd7aa368','b958dbf6-9422-4c17-bc15-5ee6462228de',_binary ''),('3f65e48f-2ad8-4366-9557-2858bd7aa368','f6d2ecb7-3be2-4507-8c17-72cdf51d71e3',_binary ''),('3f65e48f-2ad8-4366-9557-2858bd7aa368','ff9b50fe-1948-4e00-9600-c50c3a83a232',_binary '');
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
  PRIMARY KEY (`ID`),
  KEY `IDX_FU_ATTRIBUTE` (`USER_ID`,`REALM_ID`,`NAME`)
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
  `ENABLED` bit(1) NOT NULL DEFAULT b'0',
  `PROVIDER_ALIAS` varchar(255) DEFAULT NULL,
  `PROVIDER_ID` varchar(255) DEFAULT NULL,
  `STORE_TOKEN` bit(1) NOT NULL DEFAULT b'0',
  `AUTHENTICATE_BY_DEFAULT` bit(1) NOT NULL DEFAULT b'0',
  `REALM_ID` varchar(36) DEFAULT NULL,
  `ADD_TOKEN_ROLE` bit(1) NOT NULL DEFAULT b'1',
  `TRUST_EMAIL` bit(1) NOT NULL DEFAULT b'0',
  `FIRST_BROKER_LOGIN_FLOW_ID` varchar(36) DEFAULT NULL,
  `POST_BROKER_LOGIN_FLOW_ID` varchar(36) DEFAULT NULL,
  `PROVIDER_DISPLAY_NAME` varchar(255) DEFAULT NULL,
  `LINK_ONLY` bit(1) NOT NULL DEFAULT b'0',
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
  `CLIENT_ROLE` bit(1) DEFAULT NULL,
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
INSERT INTO `KEYCLOAK_ROLE` VALUES ('005d0a5e-06fa-4629-a1f4-83e0f7ac46a1','3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af',_binary '','${role_view-consent}','view-consent','3f65e48f-2ad8-4366-9557-2858bd7aa368','3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af',NULL),('0924e8bc-5193-415c-a985-9ad72e246412','4d93b99c-9841-4702-ab33-3b82554dd45b',_binary '','${role_view-events}','view-events','3f65e48f-2ad8-4366-9557-2858bd7aa368','4d93b99c-9841-4702-ab33-3b82554dd45b',NULL),('0ca1f652-c0d1-4f45-8ad4-2528dd729ad5','4d93b99c-9841-4702-ab33-3b82554dd45b',_binary '','${role_query-users}','query-users','3f65e48f-2ad8-4366-9557-2858bd7aa368','4d93b99c-9841-4702-ab33-3b82554dd45b',NULL),('0e1ad29a-a320-41b5-91e6-07447020885f','4d93b99c-9841-4702-ab33-3b82554dd45b',_binary '','${role_manage-identity-providers}','manage-identity-providers','3f65e48f-2ad8-4366-9557-2858bd7aa368','4d93b99c-9841-4702-ab33-3b82554dd45b',NULL),('10450bab-09f7-423e-a727-e38f3d70bf64','4d93b99c-9841-4702-ab33-3b82554dd45b',_binary '','${role_view-realm}','view-realm','3f65e48f-2ad8-4366-9557-2858bd7aa368','4d93b99c-9841-4702-ab33-3b82554dd45b',NULL),('14eea5a5-190e-4cee-b863-0de2cc68f00e','3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af',_binary '','${role_manage-account-links}','manage-account-links','3f65e48f-2ad8-4366-9557-2858bd7aa368','3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af',NULL),('20346188-fbc0-4f9c-b1e2-0482836d21f4','4d93b99c-9841-4702-ab33-3b82554dd45b',_binary '','${role_manage-clients}','manage-clients','3f65e48f-2ad8-4366-9557-2858bd7aa368','4d93b99c-9841-4702-ab33-3b82554dd45b',NULL),('2bd98601-b548-4017-81dc-f6e307842e9a','3f65e48f-2ad8-4366-9557-2858bd7aa368',_binary '\0','${role_offline-access}','offline_access','3f65e48f-2ad8-4366-9557-2858bd7aa368',NULL,NULL),('3093925f-99e2-4018-be8a-1ff0080950b8','b4e01c2a-a3c9-42e2-9e25-4f010f6408ee',_binary '','${role_read-token}','read-token','3f65e48f-2ad8-4366-9557-2858bd7aa368','b4e01c2a-a3c9-42e2-9e25-4f010f6408ee',NULL),('399e725a-6786-43d0-a72d-488b7c79c7c8','3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af',_binary '','${role_view-groups}','view-groups','3f65e48f-2ad8-4366-9557-2858bd7aa368','3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af',NULL),('3b6bebc6-b842-4d44-bc20-a2d19da8db39','4d93b99c-9841-4702-ab33-3b82554dd45b',_binary '','${role_query-realms}','query-realms','3f65e48f-2ad8-4366-9557-2858bd7aa368','4d93b99c-9841-4702-ab33-3b82554dd45b',NULL),('47781a96-0b2b-496c-91c6-f00fb10542ff','3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af',_binary '','${role_manage-consent}','manage-consent','3f65e48f-2ad8-4366-9557-2858bd7aa368','3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af',NULL),('592b9a99-6cc9-4cd3-826f-d52b04f6b647','4d93b99c-9841-4702-ab33-3b82554dd45b',_binary '','${role_manage-users}','manage-users','3f65e48f-2ad8-4366-9557-2858bd7aa368','4d93b99c-9841-4702-ab33-3b82554dd45b',NULL),('62662413-c1ce-4443-a5b1-5869ee43348d','4d93b99c-9841-4702-ab33-3b82554dd45b',_binary '','${role_view-identity-providers}','view-identity-providers','3f65e48f-2ad8-4366-9557-2858bd7aa368','4d93b99c-9841-4702-ab33-3b82554dd45b',NULL),('63225b3d-612d-42af-9e91-2e843fb98178','3f65e48f-2ad8-4366-9557-2858bd7aa368',_binary '\0','${role_create-realm}','create-realm','3f65e48f-2ad8-4366-9557-2858bd7aa368',NULL,NULL),('6d10dc20-b87d-47cd-a7d9-d29069670870','4d93b99c-9841-4702-ab33-3b82554dd45b',_binary '','${role_manage-events}','manage-events','3f65e48f-2ad8-4366-9557-2858bd7aa368','4d93b99c-9841-4702-ab33-3b82554dd45b',NULL),('70bc3420-b0d9-433f-bfe6-8f8ec373978d','3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af',_binary '','${role_view-profile}','view-profile','3f65e48f-2ad8-4366-9557-2858bd7aa368','3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af',NULL),('72b85bea-f932-40c9-aea6-67a4d79244ad','4d93b99c-9841-4702-ab33-3b82554dd45b',_binary '','${role_query-groups}','query-groups','3f65e48f-2ad8-4366-9557-2858bd7aa368','4d93b99c-9841-4702-ab33-3b82554dd45b',NULL),('7d1d8abf-0438-4684-8b5b-6985c6bdb1ed','4d93b99c-9841-4702-ab33-3b82554dd45b',_binary '','${role_manage-authorization}','manage-authorization','3f65e48f-2ad8-4366-9557-2858bd7aa368','4d93b99c-9841-4702-ab33-3b82554dd45b',NULL),('7fd37567-3576-47b3-a82b-d3489ded905f','4d93b99c-9841-4702-ab33-3b82554dd45b',_binary '','${role_view-authorization}','view-authorization','3f65e48f-2ad8-4366-9557-2858bd7aa368','4d93b99c-9841-4702-ab33-3b82554dd45b',NULL),('813b46fb-a5c8-4018-9f52-0b7f6a22b87d','4d93b99c-9841-4702-ab33-3b82554dd45b',_binary '','${role_manage-realm}','manage-realm','3f65e48f-2ad8-4366-9557-2858bd7aa368','4d93b99c-9841-4702-ab33-3b82554dd45b',NULL),('8b3fe13f-c6c0-4dd9-a411-4b8c44339aaf','4d93b99c-9841-4702-ab33-3b82554dd45b',_binary '','${role_query-clients}','query-clients','3f65e48f-2ad8-4366-9557-2858bd7aa368','4d93b99c-9841-4702-ab33-3b82554dd45b',NULL),('8e5e9908-67f6-473f-b39a-e3a433861a6c','3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af',_binary '','${role_view-applications}','view-applications','3f65e48f-2ad8-4366-9557-2858bd7aa368','3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af',NULL),('9226aa16-0ff6-4e29-9d18-557d8eed3d61','4d93b99c-9841-4702-ab33-3b82554dd45b',_binary '','${role_impersonation}','impersonation','3f65e48f-2ad8-4366-9557-2858bd7aa368','4d93b99c-9841-4702-ab33-3b82554dd45b',NULL),('ad4b57d8-0539-431e-a85b-f2feb10ee26d','4d93b99c-9841-4702-ab33-3b82554dd45b',_binary '','${role_view-clients}','view-clients','3f65e48f-2ad8-4366-9557-2858bd7aa368','4d93b99c-9841-4702-ab33-3b82554dd45b',NULL),('c0f6e2de-2dd4-438f-96a2-d7fba4d3c076','4d93b99c-9841-4702-ab33-3b82554dd45b',_binary '','${role_view-users}','view-users','3f65e48f-2ad8-4366-9557-2858bd7aa368','4d93b99c-9841-4702-ab33-3b82554dd45b',NULL),('da6bfd4a-6399-41f6-bd6a-a585cf7e5d27','4d93b99c-9841-4702-ab33-3b82554dd45b',_binary '','${role_create-client}','create-client','3f65e48f-2ad8-4366-9557-2858bd7aa368','4d93b99c-9841-4702-ab33-3b82554dd45b',NULL),('dd57a3e3-d5d8-4383-b955-4973b90f1ec2','3f65e48f-2ad8-4366-9557-2858bd7aa368',_binary '\0','${role_admin}','admin','3f65e48f-2ad8-4366-9557-2858bd7aa368',NULL,NULL),('e7d4951d-8085-4cd6-96bb-73f4cd1df968','3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af',_binary '','${role_manage-account}','manage-account','3f65e48f-2ad8-4366-9557-2858bd7aa368','3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af',NULL),('ed9edd1e-8b34-4866-bb01-ceee46e50fc2','3f65e48f-2ad8-4366-9557-2858bd7aa368',_binary '\0','${role_uma_authorization}','uma_authorization','3f65e48f-2ad8-4366-9557-2858bd7aa368',NULL,NULL),('f006b845-0106-45fe-a25d-d61d9d99b0d8','3f65e48f-2ad8-4366-9557-2858bd7aa368',_binary '\0','${role_default-roles}','default-roles-master','3f65e48f-2ad8-4366-9557-2858bd7aa368',NULL,NULL),('fc9f3a6b-9db6-4926-9e3e-c4543dc3ebaf','3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af',_binary '','${role_delete-account}','delete-account','3f65e48f-2ad8-4366-9557-2858bd7aa368','3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af',NULL);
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
INSERT INTO `MIGRATION_MODEL` VALUES ('oz1ps','23.0.7',1795152693);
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
INSERT INTO `PROTOCOL_MAPPER` VALUES ('0dfd7d3c-8ed8-46a3-a2e2-4f2c6b86292c','acr loa level','openid-connect','oidc-acr-mapper',NULL,'a5832a2e-2d2b-45a0-bb74-18db72d9c5b2'),('0fe9633b-2def-4404-8795-b68dcbed8d5b','updated at','openid-connect','oidc-usermodel-attribute-mapper',NULL,'ff9b50fe-1948-4e00-9600-c50c3a83a232'),('1f693fa4-d71c-4315-b0d2-be807bf93f38','address','openid-connect','oidc-address-mapper',NULL,'8489b6b9-8283-45c0-be15-e9cdd9019452'),('26eebba9-128a-499a-af2a-533add824509','username','openid-connect','oidc-usermodel-attribute-mapper',NULL,'ff9b50fe-1948-4e00-9600-c50c3a83a232'),('31549069-6819-4ac5-9fbd-4820000727b3','email','openid-connect','oidc-usermodel-attribute-mapper',NULL,'f6d2ecb7-3be2-4507-8c17-72cdf51d71e3'),('3a39f91c-8d5c-4ad2-873b-55d3d99d64f5','family name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'ff9b50fe-1948-4e00-9600-c50c3a83a232'),('3dbc664b-82d9-4494-beb7-8b984854c7b8','audience resolve','openid-connect','oidc-audience-resolve-mapper','3449dba4-3c6b-49e2-a578-b9d11d652e87',NULL),('558dabeb-e4f7-41a9-a36a-df1dde98f2db','locale','openid-connect','oidc-usermodel-attribute-mapper',NULL,'ff9b50fe-1948-4e00-9600-c50c3a83a232'),('59c1720f-c036-495c-a36a-522a40760efd','email verified','openid-connect','oidc-usermodel-property-mapper',NULL,'f6d2ecb7-3be2-4507-8c17-72cdf51d71e3'),('5b76e640-4ec3-4f9f-8c33-6bee90b37fc9','role list','saml','saml-role-list-mapper',NULL,'8cc15cc7-950e-4f81-bd7d-e553a8e5e123'),('5e76b886-ab24-4631-b29f-bb996a17e9d0','given name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'ff9b50fe-1948-4e00-9600-c50c3a83a232'),('67446091-95dd-49fa-b44f-400a2e5b15d7','picture','openid-connect','oidc-usermodel-attribute-mapper',NULL,'ff9b50fe-1948-4e00-9600-c50c3a83a232'),('68cc1f98-d212-41ac-8d24-e22a80ecd40f','birthdate','openid-connect','oidc-usermodel-attribute-mapper',NULL,'ff9b50fe-1948-4e00-9600-c50c3a83a232'),('6ed2abea-42f4-4621-9950-c6874ed2a1cc','upn','openid-connect','oidc-usermodel-attribute-mapper',NULL,'64ecd339-6050-4274-a82c-67670b5a7253'),('762a67c9-3e6a-4822-aa15-3a0c4a7cdb66','phone number','openid-connect','oidc-usermodel-attribute-mapper',NULL,'5e74d956-c448-4cb7-8b8c-11eacaf0b049'),('7cbfaef8-9992-41f4-a0c5-1b9ef057d5e5','groups','openid-connect','oidc-usermodel-realm-role-mapper',NULL,'64ecd339-6050-4274-a82c-67670b5a7253'),('7f6e1f9a-f434-44e6-9b4e-867c08452127','full name','openid-connect','oidc-full-name-mapper',NULL,'ff9b50fe-1948-4e00-9600-c50c3a83a232'),('817c3744-2741-4290-9a0c-20926a4715f9','allowed web origins','openid-connect','oidc-allowed-origins-mapper',NULL,'32a292f6-344d-4da9-9115-327a9a107b6e'),('8d99f851-f803-4622-839e-50c21c28edf1','profile','openid-connect','oidc-usermodel-attribute-mapper',NULL,'ff9b50fe-1948-4e00-9600-c50c3a83a232'),('951df389-44f6-4b31-aaa1-e627e3356497','nickname','openid-connect','oidc-usermodel-attribute-mapper',NULL,'ff9b50fe-1948-4e00-9600-c50c3a83a232'),('a6bd672a-4c8e-4e77-8bc9-bc3d95a9678f','gender','openid-connect','oidc-usermodel-attribute-mapper',NULL,'ff9b50fe-1948-4e00-9600-c50c3a83a232'),('bd949cff-ab78-4fd9-bbab-62cfdc2624c7','phone number verified','openid-connect','oidc-usermodel-attribute-mapper',NULL,'5e74d956-c448-4cb7-8b8c-11eacaf0b049'),('c43fe376-0452-4e4b-9850-0af177a6edf0','client roles','openid-connect','oidc-usermodel-client-role-mapper',NULL,'b958dbf6-9422-4c17-bc15-5ee6462228de'),('ccac9a9c-149e-482e-8220-b0a288fc117a','website','openid-connect','oidc-usermodel-attribute-mapper',NULL,'ff9b50fe-1948-4e00-9600-c50c3a83a232'),('cde85c0f-181b-4733-9467-c5e429cbe9e8','locale','openid-connect','oidc-usermodel-attribute-mapper','801007b0-808a-47e1-9ef7-3f6e5b862506',NULL),('e9993fae-9554-4b19-b6d1-b4ad4fc5a3bc','realm roles','openid-connect','oidc-usermodel-realm-role-mapper',NULL,'b958dbf6-9422-4c17-bc15-5ee6462228de'),('ed5df080-47ab-40cb-809d-904584f1f3ec','middle name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'ff9b50fe-1948-4e00-9600-c50c3a83a232'),('f70218c4-8df8-46af-a4fc-483613ca6878','zoneinfo','openid-connect','oidc-usermodel-attribute-mapper',NULL,'ff9b50fe-1948-4e00-9600-c50c3a83a232'),('fb19cb83-0e86-4f7f-b0ec-06c835c9d391','audience resolve','openid-connect','oidc-audience-resolve-mapper',NULL,'b958dbf6-9422-4c17-bc15-5ee6462228de');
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
INSERT INTO `PROTOCOL_MAPPER_CONFIG` VALUES ('0dfd7d3c-8ed8-46a3-a2e2-4f2c6b86292c','true','access.token.claim'),('0dfd7d3c-8ed8-46a3-a2e2-4f2c6b86292c','true','id.token.claim'),('0dfd7d3c-8ed8-46a3-a2e2-4f2c6b86292c','true','introspection.token.claim'),('0fe9633b-2def-4404-8795-b68dcbed8d5b','true','access.token.claim'),('0fe9633b-2def-4404-8795-b68dcbed8d5b','updated_at','claim.name'),('0fe9633b-2def-4404-8795-b68dcbed8d5b','true','id.token.claim'),('0fe9633b-2def-4404-8795-b68dcbed8d5b','true','introspection.token.claim'),('0fe9633b-2def-4404-8795-b68dcbed8d5b','long','jsonType.label'),('0fe9633b-2def-4404-8795-b68dcbed8d5b','updatedAt','user.attribute'),('0fe9633b-2def-4404-8795-b68dcbed8d5b','true','userinfo.token.claim'),('1f693fa4-d71c-4315-b0d2-be807bf93f38','true','access.token.claim'),('1f693fa4-d71c-4315-b0d2-be807bf93f38','true','id.token.claim'),('1f693fa4-d71c-4315-b0d2-be807bf93f38','true','introspection.token.claim'),('1f693fa4-d71c-4315-b0d2-be807bf93f38','country','user.attribute.country'),('1f693fa4-d71c-4315-b0d2-be807bf93f38','formatted','user.attribute.formatted'),('1f693fa4-d71c-4315-b0d2-be807bf93f38','locality','user.attribute.locality'),('1f693fa4-d71c-4315-b0d2-be807bf93f38','postal_code','user.attribute.postal_code'),('1f693fa4-d71c-4315-b0d2-be807bf93f38','region','user.attribute.region'),('1f693fa4-d71c-4315-b0d2-be807bf93f38','street','user.attribute.street'),('1f693fa4-d71c-4315-b0d2-be807bf93f38','true','userinfo.token.claim'),('26eebba9-128a-499a-af2a-533add824509','true','access.token.claim'),('26eebba9-128a-499a-af2a-533add824509','preferred_username','claim.name'),('26eebba9-128a-499a-af2a-533add824509','true','id.token.claim'),('26eebba9-128a-499a-af2a-533add824509','true','introspection.token.claim'),('26eebba9-128a-499a-af2a-533add824509','String','jsonType.label'),('26eebba9-128a-499a-af2a-533add824509','username','user.attribute'),('26eebba9-128a-499a-af2a-533add824509','true','userinfo.token.claim'),('31549069-6819-4ac5-9fbd-4820000727b3','true','access.token.claim'),('31549069-6819-4ac5-9fbd-4820000727b3','email','claim.name'),('31549069-6819-4ac5-9fbd-4820000727b3','true','id.token.claim'),('31549069-6819-4ac5-9fbd-4820000727b3','true','introspection.token.claim'),('31549069-6819-4ac5-9fbd-4820000727b3','String','jsonType.label'),('31549069-6819-4ac5-9fbd-4820000727b3','email','user.attribute'),('31549069-6819-4ac5-9fbd-4820000727b3','true','userinfo.token.claim'),('3a39f91c-8d5c-4ad2-873b-55d3d99d64f5','true','access.token.claim'),('3a39f91c-8d5c-4ad2-873b-55d3d99d64f5','family_name','claim.name'),('3a39f91c-8d5c-4ad2-873b-55d3d99d64f5','true','id.token.claim'),('3a39f91c-8d5c-4ad2-873b-55d3d99d64f5','true','introspection.token.claim'),('3a39f91c-8d5c-4ad2-873b-55d3d99d64f5','String','jsonType.label'),('3a39f91c-8d5c-4ad2-873b-55d3d99d64f5','lastName','user.attribute'),('3a39f91c-8d5c-4ad2-873b-55d3d99d64f5','true','userinfo.token.claim'),('558dabeb-e4f7-41a9-a36a-df1dde98f2db','true','access.token.claim'),('558dabeb-e4f7-41a9-a36a-df1dde98f2db','locale','claim.name'),('558dabeb-e4f7-41a9-a36a-df1dde98f2db','true','id.token.claim'),('558dabeb-e4f7-41a9-a36a-df1dde98f2db','true','introspection.token.claim'),('558dabeb-e4f7-41a9-a36a-df1dde98f2db','String','jsonType.label'),('558dabeb-e4f7-41a9-a36a-df1dde98f2db','locale','user.attribute'),('558dabeb-e4f7-41a9-a36a-df1dde98f2db','true','userinfo.token.claim'),('59c1720f-c036-495c-a36a-522a40760efd','true','access.token.claim'),('59c1720f-c036-495c-a36a-522a40760efd','email_verified','claim.name'),('59c1720f-c036-495c-a36a-522a40760efd','true','id.token.claim'),('59c1720f-c036-495c-a36a-522a40760efd','true','introspection.token.claim'),('59c1720f-c036-495c-a36a-522a40760efd','boolean','jsonType.label'),('59c1720f-c036-495c-a36a-522a40760efd','emailVerified','user.attribute'),('59c1720f-c036-495c-a36a-522a40760efd','true','userinfo.token.claim'),('5b76e640-4ec3-4f9f-8c33-6bee90b37fc9','Role','attribute.name'),('5b76e640-4ec3-4f9f-8c33-6bee90b37fc9','Basic','attribute.nameformat'),('5b76e640-4ec3-4f9f-8c33-6bee90b37fc9','false','single'),('5e76b886-ab24-4631-b29f-bb996a17e9d0','true','access.token.claim'),('5e76b886-ab24-4631-b29f-bb996a17e9d0','given_name','claim.name'),('5e76b886-ab24-4631-b29f-bb996a17e9d0','true','id.token.claim'),('5e76b886-ab24-4631-b29f-bb996a17e9d0','true','introspection.token.claim'),('5e76b886-ab24-4631-b29f-bb996a17e9d0','String','jsonType.label'),('5e76b886-ab24-4631-b29f-bb996a17e9d0','firstName','user.attribute'),('5e76b886-ab24-4631-b29f-bb996a17e9d0','true','userinfo.token.claim'),('67446091-95dd-49fa-b44f-400a2e5b15d7','true','access.token.claim'),('67446091-95dd-49fa-b44f-400a2e5b15d7','picture','claim.name'),('67446091-95dd-49fa-b44f-400a2e5b15d7','true','id.token.claim'),('67446091-95dd-49fa-b44f-400a2e5b15d7','true','introspection.token.claim'),('67446091-95dd-49fa-b44f-400a2e5b15d7','String','jsonType.label'),('67446091-95dd-49fa-b44f-400a2e5b15d7','picture','user.attribute'),('67446091-95dd-49fa-b44f-400a2e5b15d7','true','userinfo.token.claim'),('68cc1f98-d212-41ac-8d24-e22a80ecd40f','true','access.token.claim'),('68cc1f98-d212-41ac-8d24-e22a80ecd40f','birthdate','claim.name'),('68cc1f98-d212-41ac-8d24-e22a80ecd40f','true','id.token.claim'),('68cc1f98-d212-41ac-8d24-e22a80ecd40f','true','introspection.token.claim'),('68cc1f98-d212-41ac-8d24-e22a80ecd40f','String','jsonType.label'),('68cc1f98-d212-41ac-8d24-e22a80ecd40f','birthdate','user.attribute'),('68cc1f98-d212-41ac-8d24-e22a80ecd40f','true','userinfo.token.claim'),('6ed2abea-42f4-4621-9950-c6874ed2a1cc','true','access.token.claim'),('6ed2abea-42f4-4621-9950-c6874ed2a1cc','upn','claim.name'),('6ed2abea-42f4-4621-9950-c6874ed2a1cc','true','id.token.claim'),('6ed2abea-42f4-4621-9950-c6874ed2a1cc','true','introspection.token.claim'),('6ed2abea-42f4-4621-9950-c6874ed2a1cc','String','jsonType.label'),('6ed2abea-42f4-4621-9950-c6874ed2a1cc','username','user.attribute'),('6ed2abea-42f4-4621-9950-c6874ed2a1cc','true','userinfo.token.claim'),('762a67c9-3e6a-4822-aa15-3a0c4a7cdb66','true','access.token.claim'),('762a67c9-3e6a-4822-aa15-3a0c4a7cdb66','phone_number','claim.name'),('762a67c9-3e6a-4822-aa15-3a0c4a7cdb66','true','id.token.claim'),('762a67c9-3e6a-4822-aa15-3a0c4a7cdb66','true','introspection.token.claim'),('762a67c9-3e6a-4822-aa15-3a0c4a7cdb66','String','jsonType.label'),('762a67c9-3e6a-4822-aa15-3a0c4a7cdb66','phoneNumber','user.attribute'),('762a67c9-3e6a-4822-aa15-3a0c4a7cdb66','true','userinfo.token.claim'),('7cbfaef8-9992-41f4-a0c5-1b9ef057d5e5','true','access.token.claim'),('7cbfaef8-9992-41f4-a0c5-1b9ef057d5e5','groups','claim.name'),('7cbfaef8-9992-41f4-a0c5-1b9ef057d5e5','true','id.token.claim'),('7cbfaef8-9992-41f4-a0c5-1b9ef057d5e5','true','introspection.token.claim'),('7cbfaef8-9992-41f4-a0c5-1b9ef057d5e5','String','jsonType.label'),('7cbfaef8-9992-41f4-a0c5-1b9ef057d5e5','true','multivalued'),('7cbfaef8-9992-41f4-a0c5-1b9ef057d5e5','foo','user.attribute'),('7f6e1f9a-f434-44e6-9b4e-867c08452127','true','access.token.claim'),('7f6e1f9a-f434-44e6-9b4e-867c08452127','true','id.token.claim'),('7f6e1f9a-f434-44e6-9b4e-867c08452127','true','introspection.token.claim'),('7f6e1f9a-f434-44e6-9b4e-867c08452127','true','userinfo.token.claim'),('817c3744-2741-4290-9a0c-20926a4715f9','true','access.token.claim'),('817c3744-2741-4290-9a0c-20926a4715f9','true','introspection.token.claim'),('8d99f851-f803-4622-839e-50c21c28edf1','true','access.token.claim'),('8d99f851-f803-4622-839e-50c21c28edf1','profile','claim.name'),('8d99f851-f803-4622-839e-50c21c28edf1','true','id.token.claim'),('8d99f851-f803-4622-839e-50c21c28edf1','true','introspection.token.claim'),('8d99f851-f803-4622-839e-50c21c28edf1','String','jsonType.label'),('8d99f851-f803-4622-839e-50c21c28edf1','profile','user.attribute'),('8d99f851-f803-4622-839e-50c21c28edf1','true','userinfo.token.claim'),('951df389-44f6-4b31-aaa1-e627e3356497','true','access.token.claim'),('951df389-44f6-4b31-aaa1-e627e3356497','nickname','claim.name'),('951df389-44f6-4b31-aaa1-e627e3356497','true','id.token.claim'),('951df389-44f6-4b31-aaa1-e627e3356497','true','introspection.token.claim'),('951df389-44f6-4b31-aaa1-e627e3356497','String','jsonType.label'),('951df389-44f6-4b31-aaa1-e627e3356497','nickname','user.attribute'),('951df389-44f6-4b31-aaa1-e627e3356497','true','userinfo.token.claim'),('a6bd672a-4c8e-4e77-8bc9-bc3d95a9678f','true','access.token.claim'),('a6bd672a-4c8e-4e77-8bc9-bc3d95a9678f','gender','claim.name'),('a6bd672a-4c8e-4e77-8bc9-bc3d95a9678f','true','id.token.claim'),('a6bd672a-4c8e-4e77-8bc9-bc3d95a9678f','true','introspection.token.claim'),('a6bd672a-4c8e-4e77-8bc9-bc3d95a9678f','String','jsonType.label'),('a6bd672a-4c8e-4e77-8bc9-bc3d95a9678f','gender','user.attribute'),('a6bd672a-4c8e-4e77-8bc9-bc3d95a9678f','true','userinfo.token.claim'),('bd949cff-ab78-4fd9-bbab-62cfdc2624c7','true','access.token.claim'),('bd949cff-ab78-4fd9-bbab-62cfdc2624c7','phone_number_verified','claim.name'),('bd949cff-ab78-4fd9-bbab-62cfdc2624c7','true','id.token.claim'),('bd949cff-ab78-4fd9-bbab-62cfdc2624c7','true','introspection.token.claim'),('bd949cff-ab78-4fd9-bbab-62cfdc2624c7','boolean','jsonType.label'),('bd949cff-ab78-4fd9-bbab-62cfdc2624c7','phoneNumberVerified','user.attribute'),('bd949cff-ab78-4fd9-bbab-62cfdc2624c7','true','userinfo.token.claim'),('c43fe376-0452-4e4b-9850-0af177a6edf0','true','access.token.claim'),('c43fe376-0452-4e4b-9850-0af177a6edf0','resource_access.${client_id}.roles','claim.name'),('c43fe376-0452-4e4b-9850-0af177a6edf0','true','introspection.token.claim'),('c43fe376-0452-4e4b-9850-0af177a6edf0','String','jsonType.label'),('c43fe376-0452-4e4b-9850-0af177a6edf0','true','multivalued'),('c43fe376-0452-4e4b-9850-0af177a6edf0','foo','user.attribute'),('ccac9a9c-149e-482e-8220-b0a288fc117a','true','access.token.claim'),('ccac9a9c-149e-482e-8220-b0a288fc117a','website','claim.name'),('ccac9a9c-149e-482e-8220-b0a288fc117a','true','id.token.claim'),('ccac9a9c-149e-482e-8220-b0a288fc117a','true','introspection.token.claim'),('ccac9a9c-149e-482e-8220-b0a288fc117a','String','jsonType.label'),('ccac9a9c-149e-482e-8220-b0a288fc117a','website','user.attribute'),('ccac9a9c-149e-482e-8220-b0a288fc117a','true','userinfo.token.claim'),('cde85c0f-181b-4733-9467-c5e429cbe9e8','true','access.token.claim'),('cde85c0f-181b-4733-9467-c5e429cbe9e8','locale','claim.name'),('cde85c0f-181b-4733-9467-c5e429cbe9e8','true','id.token.claim'),('cde85c0f-181b-4733-9467-c5e429cbe9e8','true','introspection.token.claim'),('cde85c0f-181b-4733-9467-c5e429cbe9e8','String','jsonType.label'),('cde85c0f-181b-4733-9467-c5e429cbe9e8','locale','user.attribute'),('cde85c0f-181b-4733-9467-c5e429cbe9e8','true','userinfo.token.claim'),('e9993fae-9554-4b19-b6d1-b4ad4fc5a3bc','true','access.token.claim'),('e9993fae-9554-4b19-b6d1-b4ad4fc5a3bc','realm_access.roles','claim.name'),('e9993fae-9554-4b19-b6d1-b4ad4fc5a3bc','true','introspection.token.claim'),('e9993fae-9554-4b19-b6d1-b4ad4fc5a3bc','String','jsonType.label'),('e9993fae-9554-4b19-b6d1-b4ad4fc5a3bc','true','multivalued'),('e9993fae-9554-4b19-b6d1-b4ad4fc5a3bc','foo','user.attribute'),('ed5df080-47ab-40cb-809d-904584f1f3ec','true','access.token.claim'),('ed5df080-47ab-40cb-809d-904584f1f3ec','middle_name','claim.name'),('ed5df080-47ab-40cb-809d-904584f1f3ec','true','id.token.claim'),('ed5df080-47ab-40cb-809d-904584f1f3ec','true','introspection.token.claim'),('ed5df080-47ab-40cb-809d-904584f1f3ec','String','jsonType.label'),('ed5df080-47ab-40cb-809d-904584f1f3ec','middleName','user.attribute'),('ed5df080-47ab-40cb-809d-904584f1f3ec','true','userinfo.token.claim'),('f70218c4-8df8-46af-a4fc-483613ca6878','true','access.token.claim'),('f70218c4-8df8-46af-a4fc-483613ca6878','zoneinfo','claim.name'),('f70218c4-8df8-46af-a4fc-483613ca6878','true','id.token.claim'),('f70218c4-8df8-46af-a4fc-483613ca6878','true','introspection.token.claim'),('f70218c4-8df8-46af-a4fc-483613ca6878','String','jsonType.label'),('f70218c4-8df8-46af-a4fc-483613ca6878','zoneinfo','user.attribute'),('f70218c4-8df8-46af-a4fc-483613ca6878','true','userinfo.token.claim'),('fb19cb83-0e86-4f7f-b0ec-06c835c9d391','true','access.token.claim'),('fb19cb83-0e86-4f7f-b0ec-06c835c9d391','true','introspection.token.claim');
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
  `ENABLED` bit(1) NOT NULL DEFAULT b'0',
  `EVENTS_ENABLED` bit(1) NOT NULL DEFAULT b'0',
  `EVENTS_EXPIRATION` bigint DEFAULT NULL,
  `LOGIN_THEME` varchar(255) DEFAULT NULL,
  `NAME` varchar(255) DEFAULT NULL,
  `NOT_BEFORE` int DEFAULT NULL,
  `PASSWORD_POLICY` text,
  `REGISTRATION_ALLOWED` bit(1) NOT NULL DEFAULT b'0',
  `REMEMBER_ME` bit(1) NOT NULL DEFAULT b'0',
  `RESET_PASSWORD_ALLOWED` bit(1) NOT NULL DEFAULT b'0',
  `SOCIAL` bit(1) NOT NULL DEFAULT b'0',
  `SSL_REQUIRED` varchar(255) DEFAULT NULL,
  `SSO_IDLE_TIMEOUT` int DEFAULT NULL,
  `SSO_MAX_LIFESPAN` int DEFAULT NULL,
  `UPDATE_PROFILE_ON_SOC_LOGIN` bit(1) NOT NULL DEFAULT b'0',
  `VERIFY_EMAIL` bit(1) NOT NULL DEFAULT b'0',
  `MASTER_ADMIN_CLIENT` varchar(36) DEFAULT NULL,
  `LOGIN_LIFESPAN` int DEFAULT NULL,
  `INTERNATIONALIZATION_ENABLED` bit(1) NOT NULL DEFAULT b'0',
  `DEFAULT_LOCALE` varchar(255) DEFAULT NULL,
  `REG_EMAIL_AS_USERNAME` bit(1) NOT NULL DEFAULT b'0',
  `ADMIN_EVENTS_ENABLED` bit(1) NOT NULL DEFAULT b'0',
  `ADMIN_EVENTS_DETAILS_ENABLED` bit(1) NOT NULL DEFAULT b'0',
  `EDIT_USERNAME_ALLOWED` bit(1) NOT NULL DEFAULT b'0',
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
  `REVOKE_REFRESH_TOKEN` bit(1) NOT NULL DEFAULT b'0',
  `ACCESS_TOKEN_LIFE_IMPLICIT` int DEFAULT '0',
  `LOGIN_WITH_EMAIL_ALLOWED` bit(1) NOT NULL DEFAULT b'1',
  `DUPLICATE_EMAILS_ALLOWED` bit(1) NOT NULL DEFAULT b'0',
  `DOCKER_AUTH_FLOW` varchar(36) DEFAULT NULL,
  `REFRESH_TOKEN_MAX_REUSE` int DEFAULT '0',
  `ALLOW_USER_MANAGED_ACCESS` bit(1) NOT NULL DEFAULT b'0',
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
INSERT INTO `REALM` VALUES ('3f65e48f-2ad8-4366-9557-2858bd7aa368',60,300,60,NULL,NULL,NULL,_binary '',_binary '\0',0,NULL,'master',0,NULL,_binary '\0',_binary '\0',_binary '\0',_binary '\0','EXTERNAL',1800,36000,_binary '\0',_binary '\0','4d93b99c-9841-4702-ab33-3b82554dd45b',1800,_binary '\0',NULL,_binary '\0',_binary '\0',_binary '\0',_binary '\0',0,1,30,6,'HmacSHA1','totp','e6843a9b-ea46-4b33-b7bb-afc3e5fcfcd0','6f3dfba5-5edd-463c-9b69-04c6b53b3a3c','fc45abff-afce-4e01-8089-a727f7167921','4d4c8083-f1f8-4ea5-8811-5f327a6bb7d5','0e21d9d5-6904-48d1-8c83-77fc9543eba9',2592000,_binary '\0',900,_binary '',_binary '\0','29686f95-9d35-4e34-8a5f-f18c0575555c',0,_binary '\0',0,0,'f006b845-0106-45fe-a25d-d61d9d99b0d8');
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
INSERT INTO `REALM_ATTRIBUTE` VALUES ('_browser_header.contentSecurityPolicy','3f65e48f-2ad8-4366-9557-2858bd7aa368','frame-src \'self\'; frame-ancestors \'self\'; object-src \'none\';'),('_browser_header.contentSecurityPolicyReportOnly','3f65e48f-2ad8-4366-9557-2858bd7aa368',''),('_browser_header.referrerPolicy','3f65e48f-2ad8-4366-9557-2858bd7aa368','no-referrer'),('_browser_header.strictTransportSecurity','3f65e48f-2ad8-4366-9557-2858bd7aa368','max-age=31536000; includeSubDomains'),('_browser_header.xContentTypeOptions','3f65e48f-2ad8-4366-9557-2858bd7aa368','nosniff'),('_browser_header.xFrameOptions','3f65e48f-2ad8-4366-9557-2858bd7aa368','SAMEORIGIN'),('_browser_header.xRobotsTag','3f65e48f-2ad8-4366-9557-2858bd7aa368','none'),('_browser_header.xXSSProtection','3f65e48f-2ad8-4366-9557-2858bd7aa368','1; mode=block'),('bruteForceProtected','3f65e48f-2ad8-4366-9557-2858bd7aa368','false'),('defaultSignatureAlgorithm','3f65e48f-2ad8-4366-9557-2858bd7aa368','RS256'),('displayName','3f65e48f-2ad8-4366-9557-2858bd7aa368','Keycloak'),('displayNameHtml','3f65e48f-2ad8-4366-9557-2858bd7aa368','<div class=\"kc-logo-text\"><span>Keycloak</span></div>'),('failureFactor','3f65e48f-2ad8-4366-9557-2858bd7aa368','30'),('maxDeltaTimeSeconds','3f65e48f-2ad8-4366-9557-2858bd7aa368','43200'),('maxFailureWaitSeconds','3f65e48f-2ad8-4366-9557-2858bd7aa368','900'),('minimumQuickLoginWaitSeconds','3f65e48f-2ad8-4366-9557-2858bd7aa368','60'),('offlineSessionMaxLifespan','3f65e48f-2ad8-4366-9557-2858bd7aa368','5184000'),('offlineSessionMaxLifespanEnabled','3f65e48f-2ad8-4366-9557-2858bd7aa368','false'),('permanentLockout','3f65e48f-2ad8-4366-9557-2858bd7aa368','false'),('quickLoginCheckMilliSeconds','3f65e48f-2ad8-4366-9557-2858bd7aa368','1000'),('realmReusableOtpCode','3f65e48f-2ad8-4366-9557-2858bd7aa368','false'),('waitIncrementSeconds','3f65e48f-2ad8-4366-9557-2858bd7aa368','60');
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
INSERT INTO `REALM_EVENTS_LISTENERS` VALUES ('3f65e48f-2ad8-4366-9557-2858bd7aa368','jboss-logging');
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
  `INPUT` bit(1) NOT NULL DEFAULT b'0',
  `SECRET` bit(1) NOT NULL DEFAULT b'0',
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
INSERT INTO `REALM_REQUIRED_CREDENTIAL` VALUES ('password','password',_binary '',_binary '','3f65e48f-2ad8-4366-9557-2858bd7aa368');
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
INSERT INTO `REDIRECT_URIS` VALUES ('3449dba4-3c6b-49e2-a578-b9d11d652e87','/realms/master/account/*'),('3c7e0140-90f4-46e3-a1b4-a3cbc6ed16af','/realms/master/account/*'),('801007b0-808a-47e1-9ef7-3f6e5b862506','/admin/master/console/*');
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
  `ENABLED` bit(1) NOT NULL DEFAULT b'0',
  `DEFAULT_ACTION` bit(1) NOT NULL DEFAULT b'0',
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
INSERT INTO `REQUIRED_ACTION_PROVIDER` VALUES ('10762834-2895-4c53-95fc-8f5e9786ac5f','update_user_locale','Update User Locale','3f65e48f-2ad8-4366-9557-2858bd7aa368',_binary '',_binary '\0','update_user_locale',1000),('19b83617-e408-4dee-8fec-5b6ff81a10a2','VERIFY_EMAIL','Verify Email','3f65e48f-2ad8-4366-9557-2858bd7aa368',_binary '',_binary '\0','VERIFY_EMAIL',50),('4b40120c-e9c8-43c9-8da4-39aea4622898','webauthn-register','Webauthn Register','3f65e48f-2ad8-4366-9557-2858bd7aa368',_binary '',_binary '\0','webauthn-register',70),('562b4088-ed21-4a0b-a051-2d51de96ad98','TERMS_AND_CONDITIONS','Terms and Conditions','3f65e48f-2ad8-4366-9557-2858bd7aa368',_binary '\0',_binary '\0','TERMS_AND_CONDITIONS',20),('5f17519c-1bc3-4602-a4c2-15be5dee1a31','delete_account','Delete Account','3f65e48f-2ad8-4366-9557-2858bd7aa368',_binary '\0',_binary '\0','delete_account',60),('60c37650-70e5-4cb4-9004-aeb074a98d29','UPDATE_PASSWORD','Update Password','3f65e48f-2ad8-4366-9557-2858bd7aa368',_binary '',_binary '\0','UPDATE_PASSWORD',30),('86e8c190-bda5-4617-865f-c1baa08a4255','CONFIGURE_TOTP','Configure OTP','3f65e48f-2ad8-4366-9557-2858bd7aa368',_binary '',_binary '\0','CONFIGURE_TOTP',10),('a006f9cd-f1fe-4ec5-a426-78ff1f930791','webauthn-register-passwordless','Webauthn Register Passwordless','3f65e48f-2ad8-4366-9557-2858bd7aa368',_binary '',_binary '\0','webauthn-register-passwordless',80),('be3aba50-66bd-4549-87b1-9acf09f8608a','UPDATE_PROFILE','Update Profile','3f65e48f-2ad8-4366-9557-2858bd7aa368',_binary '',_binary '\0','UPDATE_PROFILE',40);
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
  `ALLOW_RS_REMOTE_MGMT` bit(1) NOT NULL DEFAULT b'0',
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
  `OWNER_MANAGED_ACCESS` bit(1) NOT NULL DEFAULT b'0',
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
INSERT INTO `SCOPE_MAPPING` VALUES ('3449dba4-3c6b-49e2-a578-b9d11d652e87','399e725a-6786-43d0-a72d-488b7c79c7c8'),('3449dba4-3c6b-49e2-a578-b9d11d652e87','e7d4951d-8085-4cd6-96bb-73f4cd1df968');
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
  PRIMARY KEY (`ID`),
  KEY `IDX_USER_ATTRIBUTE` (`USER_ID`),
  KEY `IDX_USER_ATTRIBUTE_NAME` (`NAME`,`VALUE`),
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
  `EMAIL_VERIFIED` bit(1) NOT NULL DEFAULT b'0',
  `ENABLED` bit(1) NOT NULL DEFAULT b'0',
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
  `REMEMBER_ME` bit(1) NOT NULL DEFAULT b'0',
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
INSERT INTO `WEB_ORIGINS` VALUES ('801007b0-808a-47e1-9ef7-3f6e5b862506','+');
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

-- Dump completed on 2026-11-20  5:31:45
