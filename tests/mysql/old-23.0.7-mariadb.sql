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
  `AUTHENTICATOR_FLOW` bit(1) NOT NULL DEFAULT b'0',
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
('02e571ee-c137-4d9e-921e-8bfee9958ed7',NULL,'reset-otp','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','9824aeb1-b529-4951-a7bf-d86bdc983986',0,20,0x00,NULL,NULL),
('07db829c-f5dc-4db5-b1d2-5245e3b3727c',NULL,NULL,'45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','67ab7b9a-9a19-43d9-8b5b-cbaf9ee637b4',1,20,0x01,'7ae138b1-c418-4891-a26b-6eef2be4b292',NULL),
('14f45c9e-14bc-4597-912a-8bc280ba54dd',NULL,'direct-grant-validate-username','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','7b6bc93f-8cc8-4ad3-8eab-f67231f26a2f',0,10,0x00,NULL,NULL),
('18a7a139-e8a5-427f-94ea-d2f58aa03019',NULL,'idp-create-user-if-unique','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','5140b1cc-bf3f-4ce1-b283-8bdb7d3301cd',2,10,0x00,NULL,'04790153-ded3-4077-b2fe-4c1f4e5899a4'),
('18c4002a-49ef-427c-aa4a-2acf1f43fb5a',NULL,'http-basic-authenticator','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','539b4ba6-3245-4ca9-99a0-a40a4b56d93e',0,10,0x00,NULL,NULL),
('18c7f5d7-9036-44da-95a3-ad394e1f9526',NULL,'registration-user-creation','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','c9984f40-6964-4723-9b11-9897e478ff06',0,20,0x00,NULL,NULL),
('30d65a12-1aed-47a8-adac-ba8e685869ea',NULL,'auth-otp-form','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','7ae138b1-c418-4891-a26b-6eef2be4b292',0,20,0x00,NULL,NULL),
('30fc3939-23a1-4dbb-aac9-bcba8728e8b3',NULL,NULL,'45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','7b6bc93f-8cc8-4ad3-8eab-f67231f26a2f',1,30,0x01,'2e5ed5d5-362a-47bc-9069-e225ec81df0d',NULL),
('418cc017-f4a2-4ebd-915d-7c232baa4fe9',NULL,NULL,'45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','7f03ed4d-2f9a-4ad8-9b7a-d403cbc13bf9',2,20,0x01,'67ab7b9a-9a19-43d9-8b5b-cbaf9ee637b4',NULL),
('441bb09a-5c48-4cb5-a336-975c5ed20b54',NULL,'auth-otp-form','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','a3e4b480-e092-45a4-8ccd-88049d138178',0,20,0x00,NULL,NULL),
('52c68a95-80af-4d14-96ed-8b30d3135229',NULL,'conditional-user-configured','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','9824aeb1-b529-4951-a7bf-d86bdc983986',0,10,0x00,NULL,NULL),
('53ff11e3-79d1-48d5-9507-f2ef2895d532',NULL,NULL,'45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','3d940eb8-1cae-4ed8-a66c-c28aea2d2a04',0,20,0x01,'7f03ed4d-2f9a-4ad8-9b7a-d403cbc13bf9',NULL),
('5d4b3560-24cb-423f-8031-a8b76eece040',NULL,'direct-grant-validate-password','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','7b6bc93f-8cc8-4ad3-8eab-f67231f26a2f',0,20,0x00,NULL,NULL),
('5edb6cb9-b92d-4b13-9a3c-a15097cd963d',NULL,'registration-terms-and-conditions','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','c9984f40-6964-4723-9b11-9897e478ff06',3,70,0x00,NULL,NULL),
('71735320-b898-49cb-a0f7-c699823bf61b',NULL,'idp-review-profile','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','d3dd6824-920d-4229-a358-98a11e92892d',0,10,0x00,NULL,'54653119-59ed-4a4f-b79f-6b8f10c8b032'),
('767db841-3541-436e-8988-eb1ff6191f48',NULL,'docker-http-basic-authenticator','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','b0ddd428-c645-4c87-8d26-70069ab02e85',0,10,0x00,NULL,NULL),
('781bff18-2fad-4adc-bbbe-bc40d26f3f5a',NULL,'client-x509','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','e4c3edd1-f0a9-4cd2-b6f3-bba52c027c97',2,40,0x00,NULL,NULL),
('7f773622-eca5-4b57-8933-f7773d24c527',NULL,'client-jwt','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','e4c3edd1-f0a9-4cd2-b6f3-bba52c027c97',2,20,0x00,NULL,NULL),
('88062149-1ece-4105-98c1-a5643d67e523',NULL,'idp-username-password-form','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','67ab7b9a-9a19-43d9-8b5b-cbaf9ee637b4',0,10,0x00,NULL,NULL),
('94324d3b-387b-4deb-9694-d9c12a6adc7d',NULL,NULL,'45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','5140b1cc-bf3f-4ce1-b283-8bdb7d3301cd',2,20,0x01,'3d940eb8-1cae-4ed8-a66c-c28aea2d2a04',NULL),
('9c402d0f-4cb3-4aac-8ba7-a1a5fc6a1d5f',NULL,'auth-username-password-form','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','a314279c-7bf2-46c8-a799-fcd6d623eef0',0,10,0x00,NULL,NULL),
('a034ecd3-13e6-4d41-a959-042d90b5e723',NULL,NULL,'45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','a314279c-7bf2-46c8-a799-fcd6d623eef0',1,20,0x01,'a3e4b480-e092-45a4-8ccd-88049d138178',NULL),
('a7326afb-9e59-44de-917a-70804ce2521a',NULL,'identity-provider-redirector','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','ca1b8688-f0bc-4e98-8542-041d760d8a60',2,25,0x00,NULL,NULL),
('a81a8f1d-0c34-4dec-8576-a4cadd41fc6b',NULL,'registration-password-action','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','c9984f40-6964-4723-9b11-9897e478ff06',0,50,0x00,NULL,NULL),
('aa8a49b7-ba29-40c0-af5d-810add671015',NULL,'registration-recaptcha-action','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','c9984f40-6964-4723-9b11-9897e478ff06',3,60,0x00,NULL,NULL),
('ab510e96-bd9f-43b6-a180-247675bc630c',NULL,'registration-page-form','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','5dc161a6-47e2-4940-9d8f-d9171854fac8',0,10,0x01,'c9984f40-6964-4723-9b11-9897e478ff06',NULL),
('b33e8bfd-ac72-4315-8ccb-da74b62d55dd',NULL,'direct-grant-validate-otp','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','2e5ed5d5-362a-47bc-9069-e225ec81df0d',0,20,0x00,NULL,NULL),
('b3c17aa6-7f99-47f2-83fb-bcbcfcf21fbe',NULL,NULL,'45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','49326a76-5f9e-4367-8f2a-1a2f37e2975e',1,40,0x01,'9824aeb1-b529-4951-a7bf-d86bdc983986',NULL),
('b42d8986-e3d4-404a-a517-1b04463f057c',NULL,'client-secret-jwt','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','e4c3edd1-f0a9-4cd2-b6f3-bba52c027c97',2,30,0x00,NULL,NULL),
('b9e57ddc-6319-4494-b218-a73f34a01bcd',NULL,'client-secret','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','e4c3edd1-f0a9-4cd2-b6f3-bba52c027c97',2,10,0x00,NULL,NULL),
('be655dde-284a-4a43-9580-9936a1fd1943',NULL,'auth-spnego','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','ca1b8688-f0bc-4e98-8542-041d760d8a60',3,20,0x00,NULL,NULL),
('ca084032-f65f-4969-89e9-86666c808fdf',NULL,'conditional-user-configured','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','7ae138b1-c418-4891-a26b-6eef2be4b292',0,10,0x00,NULL,NULL),
('d1544ef8-d484-4aca-87e6-33dc4baa2052',NULL,'reset-credential-email','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','49326a76-5f9e-4367-8f2a-1a2f37e2975e',0,20,0x00,NULL,NULL),
('d240299f-96fd-4eb8-9f87-0b25b5f44fb8',NULL,'conditional-user-configured','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','a3e4b480-e092-45a4-8ccd-88049d138178',0,10,0x00,NULL,NULL),
('d3ae58df-2dd9-4157-81a7-a4331433d532',NULL,'idp-confirm-link','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','3d940eb8-1cae-4ed8-a66c-c28aea2d2a04',0,10,0x00,NULL,NULL),
('d6eb6339-3e6f-4c3c-a598-3056476fe74e',NULL,'reset-password','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','49326a76-5f9e-4367-8f2a-1a2f37e2975e',0,30,0x00,NULL,NULL),
('ddaf9832-0c4f-4cba-997d-b8a9bd8693db',NULL,'idp-email-verification','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','7f03ed4d-2f9a-4ad8-9b7a-d403cbc13bf9',2,10,0x00,NULL,NULL),
('e3257d23-0dd1-456e-bf43-e9994ee2ce23',NULL,'auth-cookie','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','ca1b8688-f0bc-4e98-8542-041d760d8a60',2,10,0x00,NULL,NULL),
('f18ad10c-61fc-4981-aaef-d4262f96f131',NULL,NULL,'45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','d3dd6824-920d-4229-a358-98a11e92892d',0,20,0x01,'5140b1cc-bf3f-4ce1-b283-8bdb7d3301cd',NULL),
('f7c386d1-42ff-4cbc-885e-5404798f0c29',NULL,'reset-credentials-choose-user','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','49326a76-5f9e-4367-8f2a-1a2f37e2975e',0,10,0x00,NULL,NULL),
('fbbbebf5-795f-4fe0-b7be-e2917c02c87b',NULL,NULL,'45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','ca1b8688-f0bc-4e98-8542-041d760d8a60',2,30,0x01,'a314279c-7bf2-46c8-a799-fcd6d623eef0',NULL),
('fbcf0667-e7f4-4412-afc8-ff79b1bebe21',NULL,'conditional-user-configured','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','2e5ed5d5-362a-47bc-9069-e225ec81df0d',0,10,0x00,NULL,NULL);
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
  `TOP_LEVEL` bit(1) NOT NULL DEFAULT b'0',
  `BUILT_IN` bit(1) NOT NULL DEFAULT b'0',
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
('2e5ed5d5-362a-47bc-9069-e225ec81df0d','Direct Grant - Conditional OTP','Flow to determine if the OTP is required for the authentication','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','basic-flow',0x00,0x01),
('3d940eb8-1cae-4ed8-a66c-c28aea2d2a04','Handle Existing Account','Handle what to do if there is existing account with same email/username like authenticated identity provider','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','basic-flow',0x00,0x01),
('49326a76-5f9e-4367-8f2a-1a2f37e2975e','reset credentials','Reset credentials for a user if they forgot their password or something','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','basic-flow',0x01,0x01),
('5140b1cc-bf3f-4ce1-b283-8bdb7d3301cd','User creation or linking','Flow for the existing/non-existing user alternatives','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','basic-flow',0x00,0x01),
('539b4ba6-3245-4ca9-99a0-a40a4b56d93e','saml ecp','SAML ECP Profile Authentication Flow','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','basic-flow',0x01,0x01),
('5dc161a6-47e2-4940-9d8f-d9171854fac8','registration','registration flow','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','basic-flow',0x01,0x01),
('67ab7b9a-9a19-43d9-8b5b-cbaf9ee637b4','Verify Existing Account by Re-authentication','Reauthentication of existing account','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','basic-flow',0x00,0x01),
('7ae138b1-c418-4891-a26b-6eef2be4b292','First broker login - Conditional OTP','Flow to determine if the OTP is required for the authentication','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','basic-flow',0x00,0x01),
('7b6bc93f-8cc8-4ad3-8eab-f67231f26a2f','direct grant','OpenID Connect Resource Owner Grant','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','basic-flow',0x01,0x01),
('7f03ed4d-2f9a-4ad8-9b7a-d403cbc13bf9','Account verification options','Method with which to verity the existing account','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','basic-flow',0x00,0x01),
('9824aeb1-b529-4951-a7bf-d86bdc983986','Reset - Conditional OTP','Flow to determine if the OTP should be reset or not. Set to REQUIRED to force.','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','basic-flow',0x00,0x01),
('a314279c-7bf2-46c8-a799-fcd6d623eef0','forms','Username, password, otp and other auth forms.','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','basic-flow',0x00,0x01),
('a3e4b480-e092-45a4-8ccd-88049d138178','Browser - Conditional OTP','Flow to determine if the OTP is required for the authentication','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','basic-flow',0x00,0x01),
('b0ddd428-c645-4c87-8d26-70069ab02e85','docker auth','Used by Docker clients to authenticate against the IDP','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','basic-flow',0x01,0x01),
('c9984f40-6964-4723-9b11-9897e478ff06','registration form','registration form','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','form-flow',0x00,0x01),
('ca1b8688-f0bc-4e98-8542-041d760d8a60','browser','browser based authentication','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','basic-flow',0x01,0x01),
('d3dd6824-920d-4229-a358-98a11e92892d','first broker login','Actions taken after first broker login with identity provider account, which is not yet linked to any Keycloak account','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','basic-flow',0x01,0x01),
('e4c3edd1-f0a9-4cd2-b6f3-bba52c027c97','clients','Base authentication for clients','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','client-flow',0x01,0x01);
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
('04790153-ded3-4077-b2fe-4c1f4e5899a4','create unique user config','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd'),
('54653119-59ed-4a4f-b79f-6b8f10c8b032','review profile config','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd');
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
('04790153-ded3-4077-b2fe-4c1f4e5899a4','false','require.password.update.after.registration'),
('54653119-59ed-4a4f-b79f-6b8f10c8b032','missing','update.profile.on.first.login');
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
  `ENABLED` bit(1) NOT NULL DEFAULT b'0',
  `FULL_SCOPE_ALLOWED` bit(1) NOT NULL DEFAULT b'0',
  `CLIENT_ID` varchar(255) DEFAULT NULL,
  `NOT_BEFORE` int(11) DEFAULT NULL,
  `PUBLIC_CLIENT` bit(1) NOT NULL DEFAULT b'0',
  `SECRET` varchar(255) DEFAULT NULL,
  `BASE_URL` varchar(255) DEFAULT NULL,
  `BEARER_ONLY` bit(1) NOT NULL DEFAULT b'0',
  `MANAGEMENT_URL` varchar(255) DEFAULT NULL,
  `SURROGATE_AUTH_REQUIRED` bit(1) NOT NULL DEFAULT b'0',
  `REALM_ID` varchar(36) DEFAULT NULL,
  `PROTOCOL` varchar(255) DEFAULT NULL,
  `NODE_REREG_TIMEOUT` int(11) DEFAULT 0,
  `FRONTCHANNEL_LOGOUT` bit(1) NOT NULL DEFAULT b'0',
  `CONSENT_REQUIRED` bit(1) NOT NULL DEFAULT b'0',
  `NAME` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  `SERVICE_ACCOUNTS_ENABLED` bit(1) NOT NULL DEFAULT b'0',
  `CLIENT_AUTHENTICATOR_TYPE` varchar(255) DEFAULT NULL,
  `ROOT_URL` varchar(255) DEFAULT NULL,
  `DESCRIPTION` varchar(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_uca1400_ai_ci DEFAULT NULL,
  `REGISTRATION_TOKEN` varchar(255) DEFAULT NULL,
  `STANDARD_FLOW_ENABLED` bit(1) NOT NULL DEFAULT b'1',
  `IMPLICIT_FLOW_ENABLED` bit(1) NOT NULL DEFAULT b'0',
  `DIRECT_ACCESS_GRANTS_ENABLED` bit(1) NOT NULL DEFAULT b'0',
  `ALWAYS_DISPLAY_IN_CONSOLE` bit(1) NOT NULL DEFAULT b'0',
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
('02684e87-6b88-4dad-88bf-4ff3c5d5f466',0x01,0x00,'security-admin-console',0,0x01,NULL,'/admin/master/console/',0x00,NULL,0x00,'45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','openid-connect',0,0x00,0x00,'${client_security-admin-console}',0x00,'client-secret','${authAdminUrl}',NULL,NULL,0x01,0x00,0x00,0x00),
('10b1e861-ad0d-4406-89b0-9c9a389c67a6',0x01,0x00,'account-console',0,0x01,NULL,'/realms/master/account/',0x00,NULL,0x00,'45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','openid-connect',0,0x00,0x00,'${client_account-console}',0x00,'client-secret','${authBaseUrl}',NULL,NULL,0x01,0x00,0x00,0x00),
('880cb227-18b1-4f28-8301-db9eb0b7c6ab',0x01,0x00,'account',0,0x01,NULL,'/realms/master/account/',0x00,NULL,0x00,'45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','openid-connect',0,0x00,0x00,'${client_account}',0x00,'client-secret','${authBaseUrl}',NULL,NULL,0x01,0x00,0x00,0x00),
('8a48882d-fedc-4193-964c-05b01f04341d',0x01,0x00,'admin-cli',0,0x01,NULL,NULL,0x00,NULL,0x00,'45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','openid-connect',0,0x00,0x00,'${client_admin-cli}',0x00,'client-secret',NULL,NULL,NULL,0x00,0x00,0x01,0x00),
('99aa4be5-27c1-4148-9f95-f423f6c2d350',0x01,0x00,'broker',0,0x00,NULL,NULL,0x01,NULL,0x00,'45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','openid-connect',0,0x00,0x00,'${client_broker}',0x00,'client-secret',NULL,NULL,NULL,0x01,0x00,0x00,0x00),
('9ff32bcf-a496-40a3-8e9f-97f824fc9079',0x01,0x00,'master-realm',0,0x00,NULL,NULL,0x01,NULL,0x00,'45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',NULL,0,0x00,0x00,'master Realm',0x00,'client-secret',NULL,NULL,NULL,0x01,0x00,0x00,0x00);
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
  KEY `IDX_CLIENT_ATT_BY_NAME_VALUE` (`NAME`),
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
('02684e87-6b88-4dad-88bf-4ff3c5d5f466','pkce.code.challenge.method','S256'),
('02684e87-6b88-4dad-88bf-4ff3c5d5f466','post.logout.redirect.uris','+'),
('10b1e861-ad0d-4406-89b0-9c9a389c67a6','pkce.code.challenge.method','S256'),
('10b1e861-ad0d-4406-89b0-9c9a389c67a6','post.logout.redirect.uris','+'),
('880cb227-18b1-4f28-8301-db9eb0b7c6ab','post.logout.redirect.uris','+');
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
('35435cfa-1c80-42da-91aa-7d6024fb5993','web-origins','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','OpenID Connect scope for add allowed web origins to the access token','openid-connect'),
('3aaf7e24-fa11-408a-96a8-99ed685e0c3e','profile','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','OpenID Connect built-in scope: profile','openid-connect'),
('9e18aac0-0d6c-40ff-8a3c-caf3dac93d75','phone','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','OpenID Connect built-in scope: phone','openid-connect'),
('bfa11e3c-7fb8-40a3-b0a3-a0ab7994ebae','roles','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','OpenID Connect scope for add user roles to the access token','openid-connect'),
('c0ffe17b-f2b0-478e-b2bd-b128debe2d8d','acr','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','OpenID Connect scope for add acr (authentication context class reference) to the token','openid-connect'),
('c5f7af68-0569-447b-bf02-c57e73fc09ba','address','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','OpenID Connect built-in scope: address','openid-connect'),
('c741985c-d234-4bbf-a63f-193d389df5ef','email','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','OpenID Connect built-in scope: email','openid-connect'),
('de84ea23-0329-4ef0-b169-951922d459ea','role_list','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','SAML role list','saml'),
('f3d2eae7-3f1e-4714-9953-1839c116418e','offline_access','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','OpenID Connect built-in scope: offline_access','openid-connect'),
('f5c35e7d-e45f-4a6e-afa1-a3ff0da064a2','microprofile-jwt','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','Microprofile - JWT built-in scope','openid-connect');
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
('35435cfa-1c80-42da-91aa-7d6024fb5993','','consent.screen.text'),
('35435cfa-1c80-42da-91aa-7d6024fb5993','false','display.on.consent.screen'),
('35435cfa-1c80-42da-91aa-7d6024fb5993','false','include.in.token.scope'),
('3aaf7e24-fa11-408a-96a8-99ed685e0c3e','${profileScopeConsentText}','consent.screen.text'),
('3aaf7e24-fa11-408a-96a8-99ed685e0c3e','true','display.on.consent.screen'),
('3aaf7e24-fa11-408a-96a8-99ed685e0c3e','true','include.in.token.scope'),
('9e18aac0-0d6c-40ff-8a3c-caf3dac93d75','${phoneScopeConsentText}','consent.screen.text'),
('9e18aac0-0d6c-40ff-8a3c-caf3dac93d75','true','display.on.consent.screen'),
('9e18aac0-0d6c-40ff-8a3c-caf3dac93d75','true','include.in.token.scope'),
('bfa11e3c-7fb8-40a3-b0a3-a0ab7994ebae','${rolesScopeConsentText}','consent.screen.text'),
('bfa11e3c-7fb8-40a3-b0a3-a0ab7994ebae','true','display.on.consent.screen'),
('bfa11e3c-7fb8-40a3-b0a3-a0ab7994ebae','false','include.in.token.scope'),
('c0ffe17b-f2b0-478e-b2bd-b128debe2d8d','false','display.on.consent.screen'),
('c0ffe17b-f2b0-478e-b2bd-b128debe2d8d','false','include.in.token.scope'),
('c5f7af68-0569-447b-bf02-c57e73fc09ba','${addressScopeConsentText}','consent.screen.text'),
('c5f7af68-0569-447b-bf02-c57e73fc09ba','true','display.on.consent.screen'),
('c5f7af68-0569-447b-bf02-c57e73fc09ba','true','include.in.token.scope'),
('c741985c-d234-4bbf-a63f-193d389df5ef','${emailScopeConsentText}','consent.screen.text'),
('c741985c-d234-4bbf-a63f-193d389df5ef','true','display.on.consent.screen'),
('c741985c-d234-4bbf-a63f-193d389df5ef','true','include.in.token.scope'),
('de84ea23-0329-4ef0-b169-951922d459ea','${samlRoleListScopeConsentText}','consent.screen.text'),
('de84ea23-0329-4ef0-b169-951922d459ea','true','display.on.consent.screen'),
('f3d2eae7-3f1e-4714-9953-1839c116418e','${offlineAccessScopeConsentText}','consent.screen.text'),
('f3d2eae7-3f1e-4714-9953-1839c116418e','true','display.on.consent.screen'),
('f5c35e7d-e45f-4a6e-afa1-a3ff0da064a2','false','display.on.consent.screen'),
('f5c35e7d-e45f-4a6e-afa1-a3ff0da064a2','true','include.in.token.scope');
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
  `DEFAULT_SCOPE` bit(1) NOT NULL DEFAULT b'0',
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
('02684e87-6b88-4dad-88bf-4ff3c5d5f466','35435cfa-1c80-42da-91aa-7d6024fb5993',0x01),
('02684e87-6b88-4dad-88bf-4ff3c5d5f466','3aaf7e24-fa11-408a-96a8-99ed685e0c3e',0x01),
('02684e87-6b88-4dad-88bf-4ff3c5d5f466','9e18aac0-0d6c-40ff-8a3c-caf3dac93d75',0x00),
('02684e87-6b88-4dad-88bf-4ff3c5d5f466','bfa11e3c-7fb8-40a3-b0a3-a0ab7994ebae',0x01),
('02684e87-6b88-4dad-88bf-4ff3c5d5f466','c0ffe17b-f2b0-478e-b2bd-b128debe2d8d',0x01),
('02684e87-6b88-4dad-88bf-4ff3c5d5f466','c5f7af68-0569-447b-bf02-c57e73fc09ba',0x00),
('02684e87-6b88-4dad-88bf-4ff3c5d5f466','c741985c-d234-4bbf-a63f-193d389df5ef',0x01),
('02684e87-6b88-4dad-88bf-4ff3c5d5f466','f3d2eae7-3f1e-4714-9953-1839c116418e',0x00),
('02684e87-6b88-4dad-88bf-4ff3c5d5f466','f5c35e7d-e45f-4a6e-afa1-a3ff0da064a2',0x00),
('10b1e861-ad0d-4406-89b0-9c9a389c67a6','35435cfa-1c80-42da-91aa-7d6024fb5993',0x01),
('10b1e861-ad0d-4406-89b0-9c9a389c67a6','3aaf7e24-fa11-408a-96a8-99ed685e0c3e',0x01),
('10b1e861-ad0d-4406-89b0-9c9a389c67a6','9e18aac0-0d6c-40ff-8a3c-caf3dac93d75',0x00),
('10b1e861-ad0d-4406-89b0-9c9a389c67a6','bfa11e3c-7fb8-40a3-b0a3-a0ab7994ebae',0x01),
('10b1e861-ad0d-4406-89b0-9c9a389c67a6','c0ffe17b-f2b0-478e-b2bd-b128debe2d8d',0x01),
('10b1e861-ad0d-4406-89b0-9c9a389c67a6','c5f7af68-0569-447b-bf02-c57e73fc09ba',0x00),
('10b1e861-ad0d-4406-89b0-9c9a389c67a6','c741985c-d234-4bbf-a63f-193d389df5ef',0x01),
('10b1e861-ad0d-4406-89b0-9c9a389c67a6','f3d2eae7-3f1e-4714-9953-1839c116418e',0x00),
('10b1e861-ad0d-4406-89b0-9c9a389c67a6','f5c35e7d-e45f-4a6e-afa1-a3ff0da064a2',0x00),
('880cb227-18b1-4f28-8301-db9eb0b7c6ab','35435cfa-1c80-42da-91aa-7d6024fb5993',0x01),
('880cb227-18b1-4f28-8301-db9eb0b7c6ab','3aaf7e24-fa11-408a-96a8-99ed685e0c3e',0x01),
('880cb227-18b1-4f28-8301-db9eb0b7c6ab','9e18aac0-0d6c-40ff-8a3c-caf3dac93d75',0x00),
('880cb227-18b1-4f28-8301-db9eb0b7c6ab','bfa11e3c-7fb8-40a3-b0a3-a0ab7994ebae',0x01),
('880cb227-18b1-4f28-8301-db9eb0b7c6ab','c0ffe17b-f2b0-478e-b2bd-b128debe2d8d',0x01),
('880cb227-18b1-4f28-8301-db9eb0b7c6ab','c5f7af68-0569-447b-bf02-c57e73fc09ba',0x00),
('880cb227-18b1-4f28-8301-db9eb0b7c6ab','c741985c-d234-4bbf-a63f-193d389df5ef',0x01),
('880cb227-18b1-4f28-8301-db9eb0b7c6ab','f3d2eae7-3f1e-4714-9953-1839c116418e',0x00),
('880cb227-18b1-4f28-8301-db9eb0b7c6ab','f5c35e7d-e45f-4a6e-afa1-a3ff0da064a2',0x00),
('8a48882d-fedc-4193-964c-05b01f04341d','35435cfa-1c80-42da-91aa-7d6024fb5993',0x01),
('8a48882d-fedc-4193-964c-05b01f04341d','3aaf7e24-fa11-408a-96a8-99ed685e0c3e',0x01),
('8a48882d-fedc-4193-964c-05b01f04341d','9e18aac0-0d6c-40ff-8a3c-caf3dac93d75',0x00),
('8a48882d-fedc-4193-964c-05b01f04341d','bfa11e3c-7fb8-40a3-b0a3-a0ab7994ebae',0x01),
('8a48882d-fedc-4193-964c-05b01f04341d','c0ffe17b-f2b0-478e-b2bd-b128debe2d8d',0x01),
('8a48882d-fedc-4193-964c-05b01f04341d','c5f7af68-0569-447b-bf02-c57e73fc09ba',0x00),
('8a48882d-fedc-4193-964c-05b01f04341d','c741985c-d234-4bbf-a63f-193d389df5ef',0x01),
('8a48882d-fedc-4193-964c-05b01f04341d','f3d2eae7-3f1e-4714-9953-1839c116418e',0x00),
('8a48882d-fedc-4193-964c-05b01f04341d','f5c35e7d-e45f-4a6e-afa1-a3ff0da064a2',0x00),
('99aa4be5-27c1-4148-9f95-f423f6c2d350','35435cfa-1c80-42da-91aa-7d6024fb5993',0x01),
('99aa4be5-27c1-4148-9f95-f423f6c2d350','3aaf7e24-fa11-408a-96a8-99ed685e0c3e',0x01),
('99aa4be5-27c1-4148-9f95-f423f6c2d350','9e18aac0-0d6c-40ff-8a3c-caf3dac93d75',0x00),
('99aa4be5-27c1-4148-9f95-f423f6c2d350','bfa11e3c-7fb8-40a3-b0a3-a0ab7994ebae',0x01),
('99aa4be5-27c1-4148-9f95-f423f6c2d350','c0ffe17b-f2b0-478e-b2bd-b128debe2d8d',0x01),
('99aa4be5-27c1-4148-9f95-f423f6c2d350','c5f7af68-0569-447b-bf02-c57e73fc09ba',0x00),
('99aa4be5-27c1-4148-9f95-f423f6c2d350','c741985c-d234-4bbf-a63f-193d389df5ef',0x01),
('99aa4be5-27c1-4148-9f95-f423f6c2d350','f3d2eae7-3f1e-4714-9953-1839c116418e',0x00),
('99aa4be5-27c1-4148-9f95-f423f6c2d350','f5c35e7d-e45f-4a6e-afa1-a3ff0da064a2',0x00),
('9ff32bcf-a496-40a3-8e9f-97f824fc9079','35435cfa-1c80-42da-91aa-7d6024fb5993',0x01),
('9ff32bcf-a496-40a3-8e9f-97f824fc9079','3aaf7e24-fa11-408a-96a8-99ed685e0c3e',0x01),
('9ff32bcf-a496-40a3-8e9f-97f824fc9079','9e18aac0-0d6c-40ff-8a3c-caf3dac93d75',0x00),
('9ff32bcf-a496-40a3-8e9f-97f824fc9079','bfa11e3c-7fb8-40a3-b0a3-a0ab7994ebae',0x01),
('9ff32bcf-a496-40a3-8e9f-97f824fc9079','c0ffe17b-f2b0-478e-b2bd-b128debe2d8d',0x01),
('9ff32bcf-a496-40a3-8e9f-97f824fc9079','c5f7af68-0569-447b-bf02-c57e73fc09ba',0x00),
('9ff32bcf-a496-40a3-8e9f-97f824fc9079','c741985c-d234-4bbf-a63f-193d389df5ef',0x01),
('9ff32bcf-a496-40a3-8e9f-97f824fc9079','f3d2eae7-3f1e-4714-9953-1839c116418e',0x00),
('9ff32bcf-a496-40a3-8e9f-97f824fc9079','f5c35e7d-e45f-4a6e-afa1-a3ff0da064a2',0x00);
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
('f3d2eae7-3f1e-4714-9953-1839c116418e','b78a44b5-f7f7-4f7d-8028-1fa3562d773e');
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
('1e89dace-fb92-430c-91e9-5c976a9eb452','Full Scope Disabled','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','scope','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','anonymous'),
('20607785-955e-4bba-8c13-49031b72b0a9','Allowed Client Scopes','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','allowed-client-templates','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','authenticated'),
('4694342b-041c-4b81-8e3c-64c89c2f3885','Trusted Hosts','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','trusted-hosts','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','anonymous'),
('4936cdbd-715c-4da1-a3ae-f57d8d4d351f','Allowed Protocol Mapper Types','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','allowed-protocol-mappers','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','anonymous'),
('49426a82-16ad-4589-ae06-113e35d80875','rsa-enc-generated','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','rsa-enc-generated','org.keycloak.keys.KeyProvider','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',NULL),
('6cbe277c-5ba8-4f53-8984-a1c32dec9fe0','aes-generated','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','aes-generated','org.keycloak.keys.KeyProvider','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',NULL),
('6f997bc8-7edf-4155-bf3f-514c78f87fc6','Consent Required','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','consent-required','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','anonymous'),
('7ba3f22c-cd62-4ce4-a06a-c772790b1326','Max Clients Limit','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','max-clients','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','anonymous'),
('845feca3-4a33-4e70-afab-e1563f52e12f','rsa-generated','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','rsa-generated','org.keycloak.keys.KeyProvider','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',NULL),
('923fe5b9-31d8-4f8d-9fc6-755122c6c8d6','Allowed Protocol Mapper Types','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','allowed-protocol-mappers','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','authenticated'),
('aec8447a-75c7-4829-8a4f-c45224579fca','hmac-generated','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','hmac-generated','org.keycloak.keys.KeyProvider','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',NULL),
('fe8de578-8eb1-4f2c-ae22-4a5ce30b3a71','Allowed Client Scopes','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','allowed-client-templates','org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','anonymous');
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
('019040cb-788d-4b39-8e9a-20d4f67253df','aec8447a-75c7-4829-8a4f-c45224579fca','algorithm','HS256'),
('0509d3da-91ae-4d7e-be88-4a447381780c','7ba3f22c-cd62-4ce4-a06a-c772790b1326','max-clients','200'),
('0915ac91-6ec9-452d-ac45-89d20572263d','aec8447a-75c7-4829-8a4f-c45224579fca','priority','100'),
('09f8d3ca-6fad-481c-b727-a5a5c6307403','4936cdbd-715c-4da1-a3ae-f57d8d4d351f','allowed-protocol-mapper-types','oidc-full-name-mapper'),
('0bdfb566-57ec-4179-953c-4613af54af59','6cbe277c-5ba8-4f53-8984-a1c32dec9fe0','secret','mVeVVNU5U7aRimZXH-rPAg'),
('0f5e1f79-0bea-4b35-8f47-a6999c0f309c','923fe5b9-31d8-4f8d-9fc6-755122c6c8d6','allowed-protocol-mapper-types','oidc-usermodel-property-mapper'),
('14cc9eb4-da1b-4a66-8bd4-d1104bba02d8','4936cdbd-715c-4da1-a3ae-f57d8d4d351f','allowed-protocol-mapper-types','oidc-sha256-pairwise-sub-mapper'),
('19cdc43b-64ba-48c6-b3f6-06ab2dd39480','49426a82-16ad-4589-ae06-113e35d80875','priority','100'),
('26f55e4c-7e35-4e7b-9805-854b7e0df38b','fe8de578-8eb1-4f2c-ae22-4a5ce30b3a71','allow-default-scopes','true'),
('2776f7c1-40e7-49bf-8df3-bcd2de5f7fa8','4694342b-041c-4b81-8e3c-64c89c2f3885','client-uris-must-match','true'),
('2ef53712-17e4-4777-9fcf-faf7770fbbfb','845feca3-4a33-4e70-afab-e1563f52e12f','priority','100'),
('3d9bb8e5-bb21-4f28-ba38-1485cf45c36b','6cbe277c-5ba8-4f53-8984-a1c32dec9fe0','priority','100'),
('44e498cb-da6b-41f3-b3c0-903b6266cf48','923fe5b9-31d8-4f8d-9fc6-755122c6c8d6','allowed-protocol-mapper-types','oidc-full-name-mapper'),
('55b84de7-945a-47fa-9f1f-0ed04e0446ef','923fe5b9-31d8-4f8d-9fc6-755122c6c8d6','allowed-protocol-mapper-types','saml-user-attribute-mapper'),
('55bc835e-884d-477a-a69e-562800e6e188','4936cdbd-715c-4da1-a3ae-f57d8d4d351f','allowed-protocol-mapper-types','oidc-usermodel-attribute-mapper'),
('590cddb1-4fbd-415e-9f21-ebdc05e7f49d','845feca3-4a33-4e70-afab-e1563f52e12f','certificate','MIICmzCCAYMCBgGh92/s5jANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMDUyOTI5WhcNMzYxMTIwMDUzMTA5WjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDFNL1WvBtJC2ihohTNKcaAKo41UItUjB3ncFq9ile6skWbMvsefGOe1RcAvpT4r+bNDjajgc1eCowiGd0ttMLq/HwbyvUBmpFo9WywU5V/atlyPapRx4JDJh+ERIQe9yPPNpUweusazZY3fhSkDk8sdckcZs+C9kbZna8P1CFgF8Cwq2WNtA98eYdR7OfIOSyly7Kfrt3mBWphoDFVC1+FrzVKSIlRLQFvOw9Iu5b30PfCm05uJw8IfA97RSO08tPBtNL3ujdQ5hSRGuu5Fn4kyUs1DTTMTjVkABJ2K2o7yKHDXCgtz1vlBl/1m4/n9ZwrZllSatYVLQd/DjQkRvtrAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAE4UYu6pQqVF8bMtBErSvGjkdcLkwJtaHSusFWG8y52IFHAh/R+LgbWPRUYWiI3hpXSWwdPL6qw2uNB0TffiP98uzNUmhapyAHa6GtGGay9W7AFVR72Nq8J4aP62+o6c8SgdjXJ01b6/Hf+z1D+AJY/fMJfZVifKkrgQNiOuUSh2pOa08cZ199jqeqsfAYB+s9e1A0EP7sA3kKeXfs1HbZcioQQrUnf57xp+6ZTJ0qx9tp1pElvpY8sz6LyFF+anW3X/wwCjY+zL+GyWn4/DjeOIMIGYeBmmOMrrx8AC6FWw2+bEFSYzC0U2kN4xyXGLcggtNFDWchdsK3+vyef5X8o='),
('5cf5d9d3-be9a-4dea-886e-d9b8fb353084','923fe5b9-31d8-4f8d-9fc6-755122c6c8d6','allowed-protocol-mapper-types','saml-user-property-mapper'),
('6028c7db-47ef-407c-a701-fa5e45b4f7d8','49426a82-16ad-4589-ae06-113e35d80875','keyUse','ENC'),
('8413605d-e4e0-4b33-93ea-d4f5089f991f','845feca3-4a33-4e70-afab-e1563f52e12f','privateKey','MIIEpQIBAAKCAQEAxTS9VrwbSQtooaIUzSnGgCqONVCLVIwd53BavYpXurJFmzL7HnxjntUXAL6U+K/mzQ42o4HNXgqMIhndLbTC6vx8G8r1AZqRaPVssFOVf2rZcj2qUceCQyYfhESEHvcjzzaVMHrrGs2WN34UpA5PLHXJHGbPgvZG2Z2vD9QhYBfAsKtljbQPfHmHUeznyDkspcuyn67d5gVqYaAxVQtfha81SkiJUS0BbzsPSLuW99D3wptObicPCHwPe0UjtPLTwbTS97o3UOYUkRrruRZ+JMlLNQ00zE41ZAASditqO8ihw1woLc9b5QZf9ZuP5/WcK2ZZUmrWFS0Hfw40JEb7awIDAQABAoIBAACf730mkJ/BTR5ec/1hCd4rS0YvpycaxtNs1y8Lb2/52/MvacnpZC/ZQBLFkmSDsUDjy7k5aZyPxOdDh8HKEPsCcfH+KX90H955gzGVBVB9OWZ5EDuvA9uLUjzH4nFyTQvO3VKb0gx3KeTFK1Cb8QV8iV1jBeFEQNGo6fKigRKdZJ1YWCRkDYGdvia793HsJA4MioO6ygpHth+o2t9zE8zBF9Cf1GErXPnAsJfu1GPCXb4mHdFy5hJV2IGlAiSN/tJGYEum4yHS1Al69vtpgVwu20Gb0LIDZ+f66kAjIbrq3amf9ZfWmggkRnEsLnZGxgoCIuyJX7QmuV+ELn7JiC0CgYEA/+9mMWIZ0qusCiWH08qadpRYt82Hbt9ifKVcQLrDiUGbuh0N9/3yhP/9thbIaJWzGeznX4T7dj1KWkZm9T5zhLsD3i/Sp3DNkgk4aKVr8KaknqLBKKWdek/YQTnMNLYHNauWIUvznf+7AVXVqSJYv+LD0g4HEBr8QD2EKlmFCu8CgYEAxUGH8pnq1xt7VRrsp1rqwhXx3+IOWbNKQyU0P2Q8EDKRq4S/cSFogpMUbarWSV5cfhy3RrxWbcMLvga7uRBoIeRX6Fty3VWxgk2t9XeVYqebOnhe2+TgwrctYUHsm54Y4yY1Ezrx72w6xhTL5IjRbKCBJct1Oub3rxqtyQvJh0UCgYEA4slnW9EbIsP+ocsZ7gF1GChh6RVVslh99AevlKgqRsD9VlESpLLBqTsRvb24fnxQhWOYrtqu3Np4vT/vUdeyE2aIieUEnFznvEUxWAFlgYyZCP0dfoAq6ExCS6IEopy+DL/sO7sKt/H46rj9qG8IB5jQfpzxg0L2TZJ1P/WtX78CgYEAvfBl+cMgENWTotV0P4oaN51t9Ij2DIXJ4nH2p3vbIjWvcxs2RLdIrUL3DsrL4IYORhlcma5NAxAnRGmzZXZY7xmzVDiKmHolnTUzZwQpQn/lxx2VKeRwUM6V0erq7MYFbOSjgsrloAf1aDsqQftEvXaoJT6OuZMhuOjVopvJCIkCgYEAzcpFP/MArTZ0hFelDK7BaTTyP7MB7Ns3tu/1OnRjcTTC9XPKrbqkMPOqT/bDPHf+NcHJjiIUQ4zQ9NtrC9BXF/kOjBUHPWgsd159G5Zvg9JE7jO4ISoVOcMJxlcg62dqDuf6CwMt1zewEgOaocHjkuuRTT/TkPjFJ7YzrdgWWvE='),
('8bb68ad9-6c66-4253-bf83-cd2711765273','923fe5b9-31d8-4f8d-9fc6-755122c6c8d6','allowed-protocol-mapper-types','oidc-usermodel-attribute-mapper'),
('a4024413-40e1-404c-87c9-b68ebf8519af','4694342b-041c-4b81-8e3c-64c89c2f3885','host-sending-registration-request-must-match','true'),
('a8aeeb63-833a-4f65-9d2b-08a31e2093d6','923fe5b9-31d8-4f8d-9fc6-755122c6c8d6','allowed-protocol-mapper-types','saml-role-list-mapper'),
('a8c1737d-520d-4804-ada1-51d23823d84e','6cbe277c-5ba8-4f53-8984-a1c32dec9fe0','kid','87eca279-c230-4a81-bb15-9ad832ada5b0'),
('a902dc20-e873-4f17-8f90-ba07302310da','4936cdbd-715c-4da1-a3ae-f57d8d4d351f','allowed-protocol-mapper-types','oidc-usermodel-property-mapper'),
('b0e6e6f7-ce71-47d0-955b-04ac3af58ed8','845feca3-4a33-4e70-afab-e1563f52e12f','keyUse','SIG'),
('b1a7e9d4-ab79-48af-a52e-4b8760705c44','923fe5b9-31d8-4f8d-9fc6-755122c6c8d6','allowed-protocol-mapper-types','oidc-sha256-pairwise-sub-mapper'),
('b71f1fb4-40b3-446f-bde0-9ba37b04fa1b','4936cdbd-715c-4da1-a3ae-f57d8d4d351f','allowed-protocol-mapper-types','saml-user-property-mapper'),
('c355beb6-969a-4d43-b258-255b1943fa1d','49426a82-16ad-4589-ae06-113e35d80875','certificate','MIICmzCCAYMCBgGh92/umTANBgkqhkiG9w0BAQsFADARMQ8wDQYDVQQDDAZtYXN0ZXIwHhcNMjYxMTIwMDUyOTMwWhcNMzYxMTIwMDUzMTEwWjARMQ8wDQYDVQQDDAZtYXN0ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC45ED/s+W7pLOeFjSUpt1cxS4V/YyUNifoKyY3w1MUFmGxvQ0SY46DTG/XF9Xlu0HWfBRp67QTVwEcAqu1XemizifCQSrna0c+P8f34j8uDhf2+rnmLkrPnTgeBoknBPG6Jlmr1Hr1a+ObCDRA6M6ocmeA78BpbeOyKXff5aFH0koFP5OkBiIlvxYQcYgY0UGkm0TSg7bxyNVZsCUpMiwuPkXGRAsHVnIho2SykfjBAr5j8vrT58K4glUlq1pD0U06Pa9rs1EQ5k0PXBgfhSua7574fF4L/0A5B405LCprKJYc/xoWIU6UeiklPtlVWt252RmXh8xMlN0FrMpApnHzAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAJPSKo91SOQ5JzFmIBnc/VnymyQPFlYbd5yImah2VMXJg7FAneThdQ+wnzLl+Xv7qjQ8A5tKAdg5MhrNdx4JKQ0T9Avu6PSBB49V/kUKpgFFgwW2yyF7YX33EHHuFdUIga79FyXGcpQ4MKjg5HQvQ0XtghY4dSiWAQlPJ3QGZg7Ptjt73jCnS3+xVGBBgeWZPWk5moFlGs4I/5A20vU6z9au6BIJfyibUKU4v2KN/BrmgcWUtwV87pmHGj/OfjXfb9MhEUyk+7VaSAmjGysuBYCBvPUrODmASa31YL/wKDRUbh/0BVp9jej9d3EHF+jCjUTlMM+X2xzOfzHxGDw2YKE='),
('d7932f61-ae49-41f9-ba37-9def9c4db708','4936cdbd-715c-4da1-a3ae-f57d8d4d351f','allowed-protocol-mapper-types','saml-user-attribute-mapper'),
('db013e92-e94b-4001-be11-4d0cda6302f8','923fe5b9-31d8-4f8d-9fc6-755122c6c8d6','allowed-protocol-mapper-types','oidc-address-mapper'),
('db933b6a-f7f0-4e2a-af0c-1a016c101dd1','4936cdbd-715c-4da1-a3ae-f57d8d4d351f','allowed-protocol-mapper-types','saml-role-list-mapper'),
('dd8e2994-9a36-4ef7-84e3-a67dcc574866','aec8447a-75c7-4829-8a4f-c45224579fca','secret','snHiQN1aa0eBRy5FLxRJi1yuiJTbSNGn17IAUxTexuwHV70xxHdIrtYNKYRNu_KEvISHunQoY0mN5CY2TuCu4w'),
('e8a940d4-f032-4709-943b-61a5e13a6a96','49426a82-16ad-4589-ae06-113e35d80875','algorithm','RSA-OAEP'),
('eee3a998-dc1b-468a-86e8-88d26a8efabf','4936cdbd-715c-4da1-a3ae-f57d8d4d351f','allowed-protocol-mapper-types','oidc-address-mapper'),
('f69fe943-b2f7-4c0b-8d42-ae89628021fc','49426a82-16ad-4589-ae06-113e35d80875','privateKey','MIIEowIBAAKCAQEAuORA/7Plu6SznhY0lKbdXMUuFf2MlDYn6CsmN8NTFBZhsb0NEmOOg0xv1xfV5btB1nwUaeu0E1cBHAKrtV3pos4nwkEq52tHPj/H9+I/Lg4X9vq55i5Kz504HgaJJwTxuiZZq9R69Wvjmwg0QOjOqHJngO/AaW3jsil33+WhR9JKBT+TpAYiJb8WEHGIGNFBpJtE0oO28cjVWbAlKTIsLj5FxkQLB1ZyIaNkspH4wQK+Y/L60+fCuIJVJataQ9FNOj2va7NREOZND1wYH4Urmu+e+HxeC/9AOQeNOSwqayiWHP8aFiFOlHopJT7ZVVrdudkZl4fMTJTdBazKQKZx8wIDAQABAoIBAA25m/2fXCF204KbwWF7lZkqZgZp4QKrloDMmzSugj9OfggUsaC41T538SF1eoJoSTXj1hwazC5XWhS7OgXnp81XImpwLgAp3YsIbw6+s9P2Zd8Gs8AblaAd2qmX8Jx96HfaGvP/fPU1AhtjG4XqAlVM0NQoeA8bgjiajXSIdlV/bTLs8IynHPHLAcMu/Vr74U9w+KjLI5pdrpZtUsOpC/24v3IuoAzSqP5jnMOgoGL8Gf+Z9uLOLtRfjUBXXHCyooxHI2VjowkdbZ70yTiitMj01rxvRQBW4mvYYulJVz7Yz/kTpH3olfGpXsTzkSStApsOaZb/VFJfI6S5rbDoLlkCgYEA+ksrAZW9yJW6Ge31X1cZeeGPyOMS/Aj0dm/ifd49d01DM9CIXcDSrRHbdca7Vr6oGppZVDYgZ3kywTjFdM5t0c23VfzjDmr0EUkQX/jWg8ui7ALKZ//R2Uomb8d/x+Nd0s63oFYMBP9iEWGZXS23arADNXjcwzCoS3NRwr7I3AUCgYEAvRtebNJdhkuP+s8lkdd9kPd+MSxwPFR6Bfp9Ijc7qF4FevEmv3VqQiN7XKzvoIDvFXbG7oImMsCva4StPDoiOC3et320Ffx7o+QOxnEXga1uf238ZYTXv4IR2spubBj4PJo7L15Bz/Z6hgpZ3Sy8D6Jh1AyEqINaLUid8Ob075cCgYEA46hfU6+50aqufUs9thxpJb0OpXA1Il2azedyoX31doAmMgjpIC108sqdTQEYAQylppzhx4D79GH+0lUq9NWWehCdQ28jr0eE+/vzEvgpVfNxGy5moDXFz9hsIZvaFBwwiMBRsVrSz/DiaGDXuDMO89Fo+cgXNMsbKJWZtoMF+2kCgYBsAROe507PAp0KzABTGVX308JY5156tmyyuWt6fT0vXfOXUd+lfbPgbk9okMSTUNA73Ail8+NJHU+TAsXGHhWpLFmFRt/xprAe3IOrxq98OsdfNDvw5zwpfmogIXmLd39fbV7cIONJmSZFI+hLL9+AtmdVKokhjVOVhWHfUqkVpQKBgCUwJ5noDwJ3hqATPMhueCW70rYcGxgykpCdkAYZ0mCXOM+7wgBffzffdaTR07Wahj9VOkDNAjGAip5eH9EzU/yt1/ozgkO/ppJjDAYAunBTrAlaF7/Hxet+TYkiuR9HzmuYClTv1DLPaSxZnk2oJZRhcHAregBHT2MtRNSNcsBc'),
('f899002d-15ec-4e40-9072-3d9fb3364ba7','20607785-955e-4bba-8c13-49031b72b0a9','allow-default-scopes','true'),
('f8fe993a-bcc0-4ed5-ab79-efd558e2c408','aec8447a-75c7-4829-8a4f-c45224579fca','kid','8f7655ef-fc55-4c6f-a27c-c451d66be111');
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
('283869b4-c88d-4ccc-b384-281a65869382','12821464-b0ea-4405-9948-c824e8072ce7'),
('283869b4-c88d-4ccc-b384-281a65869382','12a0d8b6-21d0-4554-a3f3-9b190070f639'),
('283869b4-c88d-4ccc-b384-281a65869382','138e0723-4ba8-4aad-9f82-a8da7cb6bd9c'),
('283869b4-c88d-4ccc-b384-281a65869382','1532e4cb-6eb0-48cd-89c3-595095875574'),
('283869b4-c88d-4ccc-b384-281a65869382','1a6e07d2-b54b-4ec1-abf1-adb3aee62746'),
('283869b4-c88d-4ccc-b384-281a65869382','36fc2d77-1231-4b15-bc74-105bb3299c4d'),
('283869b4-c88d-4ccc-b384-281a65869382','3ca58bec-5a27-434d-9f49-d2a33682f20d'),
('283869b4-c88d-4ccc-b384-281a65869382','4aa4efa1-93c8-4581-8a1b-ac91a47b63b3'),
('283869b4-c88d-4ccc-b384-281a65869382','4f2f1d32-8252-4497-92b7-aded9ac72864'),
('283869b4-c88d-4ccc-b384-281a65869382','580d343b-93c8-4d94-a605-47769f8ee2fb'),
('283869b4-c88d-4ccc-b384-281a65869382','627de2e1-a4eb-49c3-9d63-ba16163962ef'),
('283869b4-c88d-4ccc-b384-281a65869382','74645326-c8f6-4f5f-81f3-6e609fe5c4cb'),
('283869b4-c88d-4ccc-b384-281a65869382','74ac8af7-a43b-40e2-b6d8-b59b70005ed4'),
('283869b4-c88d-4ccc-b384-281a65869382','8acecd4e-1fb6-4363-8f18-e8b5a8d63381'),
('283869b4-c88d-4ccc-b384-281a65869382','9706ca2b-7f1d-405c-afbf-c04663700512'),
('283869b4-c88d-4ccc-b384-281a65869382','a4caddcc-db72-4018-953d-58263b573f5e'),
('283869b4-c88d-4ccc-b384-281a65869382','e0380da9-9a00-4396-95d0-1a98312c9175'),
('283869b4-c88d-4ccc-b384-281a65869382','e7da267f-12ba-4274-987a-1f6da7b9fbf1'),
('283869b4-c88d-4ccc-b384-281a65869382','f426b2e7-207b-4779-9f15-c1fc06e5c02b'),
('652df54d-cb38-4c19-ba14-afabafb5c6bf','e7fc2d85-2869-436f-ab16-1f95f6524757'),
('6bfa157d-62da-4909-bcda-fba0f87d9d58','7140183d-f5d7-4b13-bcab-b117b624d0c4'),
('6bfa157d-62da-4909-bcda-fba0f87d9d58','80dabcd3-44ba-4d1f-b19d-0447b5312819'),
('6bfa157d-62da-4909-bcda-fba0f87d9d58','b78a44b5-f7f7-4f7d-8028-1fa3562d773e'),
('6bfa157d-62da-4909-bcda-fba0f87d9d58','e5bac978-acf8-456e-ae85-1e4cd18fa0ff'),
('74645326-c8f6-4f5f-81f3-6e609fe5c4cb','580d343b-93c8-4d94-a605-47769f8ee2fb'),
('80dabcd3-44ba-4d1f-b19d-0447b5312819','3114df80-5a47-4ec8-a48a-6b1f28151e9d'),
('8acecd4e-1fb6-4363-8f18-e8b5a8d63381','12a0d8b6-21d0-4554-a3f3-9b190070f639'),
('8acecd4e-1fb6-4363-8f18-e8b5a8d63381','138e0723-4ba8-4aad-9f82-a8da7cb6bd9c');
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
('1.0.0.Final-KEYCLOAK-5461','sthorger@redhat.com','META-INF/jpa-changelog-1.0.0.Final.xml','2026-11-20 05:30:55',1,'EXECUTED','9:6f1016664e21e16d26517a4418f5e3df','createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.0.0.Final-KEYCLOAK-5461','sthorger@redhat.com','META-INF/db2-jpa-changelog-1.0.0.Final.xml','2026-11-20 05:30:56',2,'MARK_RAN','9:828775b1596a07d1200ba1d49e5e3941','createTable tableName=APPLICATION_DEFAULT_ROLES; createTable tableName=CLIENT; createTable tableName=CLIENT_SESSION; createTable tableName=CLIENT_SESSION_ROLE; createTable tableName=COMPOSITE_ROLE; createTable tableName=CREDENTIAL; createTable tab...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.1.0.Beta1','sthorger@redhat.com','META-INF/jpa-changelog-1.1.0.Beta1.xml','2026-11-20 05:30:56',3,'EXECUTED','9:5f090e44a7d595883c1fb61f4b41fd38','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=CLIENT_ATTRIBUTES; createTable tableName=CLIENT_SESSION_NOTE; createTable tableName=APP_NODE_REGISTRATIONS; addColumn table...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.1.0.Final','sthorger@redhat.com','META-INF/jpa-changelog-1.1.0.Final.xml','2026-11-20 05:30:56',4,'EXECUTED','9:c07e577387a3d2c04d1adc9aaad8730e','renameColumn newColumnName=EVENT_TIME, oldColumnName=TIME, tableName=EVENT_ENTITY','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.2.0.Beta1','psilva@redhat.com','META-INF/jpa-changelog-1.2.0.Beta1.xml','2026-11-20 05:30:56',5,'EXECUTED','9:b68ce996c655922dbcd2fe6b6ae72686','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.2.0.Beta1','psilva@redhat.com','META-INF/db2-jpa-changelog-1.2.0.Beta1.xml','2026-11-20 05:30:56',6,'MARK_RAN','9:543b5c9989f024fe35c6f6c5a97de88e','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION; createTable tableName=PROTOCOL_MAPPER; createTable tableName=PROTOCOL_MAPPER_CONFIG; createTable tableName=...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.2.0.RC1','bburke@redhat.com','META-INF/jpa-changelog-1.2.0.CR1.xml','2026-11-20 05:30:57',7,'EXECUTED','9:765afebbe21cf5bbca048e632df38336','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.2.0.RC1','bburke@redhat.com','META-INF/db2-jpa-changelog-1.2.0.CR1.xml','2026-11-20 05:30:57',8,'MARK_RAN','9:db4a145ba11a6fdaefb397f6dbf829a1','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=MIGRATION_MODEL; createTable tableName=IDENTITY_P...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.2.0.Final','keycloak','META-INF/jpa-changelog-1.2.0.Final.xml','2026-11-20 05:30:57',9,'EXECUTED','9:9d05c7be10cdb873f8bcb41bc3a8ab23','update tableName=CLIENT; update tableName=CLIENT; update tableName=CLIENT','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.3.0','bburke@redhat.com','META-INF/jpa-changelog-1.3.0.xml','2026-11-20 05:30:58',10,'EXECUTED','9:18593702353128d53111f9b1ff0b82b8','delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete tableName=USER_SESSION; createTable tableName=ADMI...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.4.0','bburke@redhat.com','META-INF/jpa-changelog-1.4.0.xml','2026-11-20 05:30:58',11,'EXECUTED','9:6122efe5f090e41a85c0f1c9e52cbb62','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.4.0','bburke@redhat.com','META-INF/db2-jpa-changelog-1.4.0.xml','2026-11-20 05:30:58',12,'MARK_RAN','9:e1ff28bf7568451453f844c5d54bb0b5','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.5.0','bburke@redhat.com','META-INF/jpa-changelog-1.5.0.xml','2026-11-20 05:30:58',13,'EXECUTED','9:7af32cd8957fbc069f796b61217483fd','delete tableName=CLIENT_SESSION_AUTH_STATUS; delete tableName=CLIENT_SESSION_ROLE; delete tableName=CLIENT_SESSION_PROT_MAPPER; delete tableName=CLIENT_SESSION_NOTE; delete tableName=CLIENT_SESSION; delete tableName=USER_SESSION_NOTE; delete table...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.6.1_from15','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-20 05:30:58',14,'EXECUTED','9:6005e15e84714cd83226bf7879f54190','addColumn tableName=REALM; addColumn tableName=KEYCLOAK_ROLE; addColumn tableName=CLIENT; createTable tableName=OFFLINE_USER_SESSION; createTable tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_US_SES_PK2, tableName=...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.6.1_from16-pre','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-20 05:30:58',15,'MARK_RAN','9:bf656f5a2b055d07f314431cae76f06c','delete tableName=OFFLINE_CLIENT_SESSION; delete tableName=OFFLINE_USER_SESSION','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.6.1_from16','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-20 05:30:58',16,'MARK_RAN','9:f8dadc9284440469dcf71e25ca6ab99b','dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_US_SES_PK, tableName=OFFLINE_USER_SESSION; dropPrimaryKey constraintName=CONSTRAINT_OFFLINE_CL_SES_PK, tableName=OFFLINE_CLIENT_SESSION; addColumn tableName=OFFLINE_USER_SESSION; update tableName=OF...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.6.1','mposolda@redhat.com','META-INF/jpa-changelog-1.6.1.xml','2026-11-20 05:30:58',17,'EXECUTED','9:d41d8cd98f00b204e9800998ecf8427e','empty','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.7.0','bburke@redhat.com','META-INF/jpa-changelog-1.7.0.xml','2026-11-20 05:30:59',18,'EXECUTED','9:3368ff0be4c2855ee2dd9ca813b38d8e','createTable tableName=KEYCLOAK_GROUP; createTable tableName=GROUP_ROLE_MAPPING; createTable tableName=GROUP_ATTRIBUTE; createTable tableName=USER_GROUP_MEMBERSHIP; createTable tableName=REALM_DEFAULT_GROUPS; addColumn tableName=IDENTITY_PROVIDER; ...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.8.0','mposolda@redhat.com','META-INF/jpa-changelog-1.8.0.xml','2026-11-20 05:30:59',19,'EXECUTED','9:8ac2fb5dd030b24c0570a763ed75ed20','addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.8.0-2','keycloak','META-INF/jpa-changelog-1.8.0.xml','2026-11-20 05:30:59',20,'EXECUTED','9:f91ddca9b19743db60e3057679810e6c','dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.8.0','mposolda@redhat.com','META-INF/db2-jpa-changelog-1.8.0.xml','2026-11-20 05:30:59',21,'MARK_RAN','9:831e82914316dc8a57dc09d755f23c51','addColumn tableName=IDENTITY_PROVIDER; createTable tableName=CLIENT_TEMPLATE; createTable tableName=CLIENT_TEMPLATE_ATTRIBUTES; createTable tableName=TEMPLATE_SCOPE_MAPPING; dropNotNullConstraint columnName=CLIENT_ID, tableName=PROTOCOL_MAPPER; ad...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.8.0-2','keycloak','META-INF/db2-jpa-changelog-1.8.0.xml','2026-11-20 05:30:59',22,'MARK_RAN','9:f91ddca9b19743db60e3057679810e6c','dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; update tableName=CREDENTIAL','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.9.0','mposolda@redhat.com','META-INF/jpa-changelog-1.9.0.xml','2026-11-20 05:30:59',23,'EXECUTED','9:bc3d0f9e823a69dc21e23e94c7a94bb1','update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=REALM; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=REALM; update tableName=REALM; customChange; dr...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.9.1','keycloak','META-INF/jpa-changelog-1.9.1.xml','2026-11-20 05:30:59',24,'EXECUTED','9:c9999da42f543575ab790e76439a2679','modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=PUBLIC_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.9.1','keycloak','META-INF/db2-jpa-changelog-1.9.1.xml','2026-11-20 05:30:59',25,'MARK_RAN','9:0d6c65c6f58732d81569e77b10ba301d','modifyDataType columnName=PRIVATE_KEY, tableName=REALM; modifyDataType columnName=CERTIFICATE, tableName=REALM','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('1.9.2','keycloak','META-INF/jpa-changelog-1.9.2.xml','2026-11-20 05:30:59',26,'EXECUTED','9:fc576660fc016ae53d2d4778d84d86d0','createIndex indexName=IDX_USER_EMAIL, tableName=USER_ENTITY; createIndex indexName=IDX_USER_ROLE_MAPPING, tableName=USER_ROLE_MAPPING; createIndex indexName=IDX_USER_GROUP_MAPPING, tableName=USER_GROUP_MEMBERSHIP; createIndex indexName=IDX_USER_CO...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('authz-2.0.0','psilva@redhat.com','META-INF/jpa-changelog-authz-2.0.0.xml','2026-11-20 05:31:00',27,'EXECUTED','9:43ed6b0da89ff77206289e87eaa9c024','createTable tableName=RESOURCE_SERVER; addPrimaryKey constraintName=CONSTRAINT_FARS, tableName=RESOURCE_SERVER; addUniqueConstraint constraintName=UK_AU8TT6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER; createTable tableName=RESOURCE_SERVER_RESOU...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('authz-2.5.1','psilva@redhat.com','META-INF/jpa-changelog-authz-2.5.1.xml','2026-11-20 05:31:00',28,'EXECUTED','9:44bae577f551b3738740281eceb4ea70','update tableName=RESOURCE_SERVER_POLICY','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('2.1.0-KEYCLOAK-5461','bburke@redhat.com','META-INF/jpa-changelog-2.1.0.xml','2026-11-20 05:31:00',29,'EXECUTED','9:bd88e1f833df0420b01e114533aee5e8','createTable tableName=BROKER_LINK; createTable tableName=FED_USER_ATTRIBUTE; createTable tableName=FED_USER_CONSENT; createTable tableName=FED_USER_CONSENT_ROLE; createTable tableName=FED_USER_CONSENT_PROT_MAPPER; createTable tableName=FED_USER_CR...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('2.2.0','bburke@redhat.com','META-INF/jpa-changelog-2.2.0.xml','2026-11-20 05:31:00',30,'EXECUTED','9:a7022af5267f019d020edfe316ef4371','addColumn tableName=ADMIN_EVENT_ENTITY; createTable tableName=CREDENTIAL_ATTRIBUTE; createTable tableName=FED_CREDENTIAL_ATTRIBUTE; modifyDataType columnName=VALUE, tableName=CREDENTIAL; addForeignKeyConstraint baseTableName=FED_CREDENTIAL_ATTRIBU...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('2.3.0','bburke@redhat.com','META-INF/jpa-changelog-2.3.0.xml','2026-11-20 05:31:01',31,'EXECUTED','9:fc155c394040654d6a79227e56f5e25a','createTable tableName=FEDERATED_USER; addPrimaryKey constraintName=CONSTR_FEDERATED_USER, tableName=FEDERATED_USER; dropDefaultValue columnName=TOTP, tableName=USER_ENTITY; dropColumn columnName=TOTP, tableName=USER_ENTITY; addColumn tableName=IDE...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('2.4.0','bburke@redhat.com','META-INF/jpa-changelog-2.4.0.xml','2026-11-20 05:31:01',32,'EXECUTED','9:eac4ffb2a14795e5dc7b426063e54d88','customChange','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('2.5.0','bburke@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-20 05:31:01',33,'EXECUTED','9:54937c05672568c4c64fc9524c1e9462','customChange; modifyDataType columnName=USER_ID, tableName=OFFLINE_USER_SESSION','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('2.5.0-unicode-oracle','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-20 05:31:01',34,'MARK_RAN','9:3a32bace77c84d7678d035a7f5a8084e','modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('2.5.0-unicode-other-dbs','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-20 05:31:01',35,'EXECUTED','9:33d72168746f81f98ae3a1e8e0ca3554','modifyDataType columnName=DESCRIPTION, tableName=AUTHENTICATION_FLOW; modifyDataType columnName=DESCRIPTION, tableName=CLIENT_TEMPLATE; modifyDataType columnName=DESCRIPTION, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=DESCRIPTION,...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('2.5.0-duplicate-email-support','slawomir@dabek.name','META-INF/jpa-changelog-2.5.0.xml','2026-11-20 05:31:01',36,'EXECUTED','9:61b6d3d7a4c0e0024b0c839da283da0c','addColumn tableName=REALM','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('2.5.0-unique-group-names','hmlnarik@redhat.com','META-INF/jpa-changelog-2.5.0.xml','2026-11-20 05:31:01',37,'EXECUTED','9:8dcac7bdf7378e7d823cdfddebf72fda','addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('2.5.1','bburke@redhat.com','META-INF/jpa-changelog-2.5.1.xml','2026-11-20 05:31:01',38,'EXECUTED','9:a2b870802540cb3faa72098db5388af3','addColumn tableName=FED_USER_CONSENT','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('3.0.0','bburke@redhat.com','META-INF/jpa-changelog-3.0.0.xml','2026-11-20 05:31:01',39,'EXECUTED','9:132a67499ba24bcc54fb5cbdcfe7e4c0','addColumn tableName=IDENTITY_PROVIDER','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('3.2.0-fix','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-20 05:31:01',40,'MARK_RAN','9:938f894c032f5430f2b0fafb1a243462','addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('3.2.0-fix-with-keycloak-5416','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-20 05:31:01',41,'MARK_RAN','9:845c332ff1874dc5d35974b0babf3006','dropIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS; addNotNullConstraint columnName=REALM_ID, tableName=CLIENT_INITIAL_ACCESS; createIndex indexName=IDX_CLIENT_INIT_ACC_REALM, tableName=CLIENT_INITIAL_ACCESS','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('3.2.0-fix-offline-sessions','hmlnarik','META-INF/jpa-changelog-3.2.0.xml','2026-11-20 05:31:01',42,'EXECUTED','9:fc86359c079781adc577c5a217e4d04c','customChange','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('3.2.0-fixed','keycloak','META-INF/jpa-changelog-3.2.0.xml','2026-11-20 05:31:03',43,'EXECUTED','9:59a64800e3c0d09b825f8a3b444fa8f4','addColumn tableName=REALM; dropPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_PK2, tableName=OFFLINE_CLIENT_SESSION; dropColumn columnName=CLIENT_SESSION_ID, tableName=OFFLINE_CLIENT_SESSION; addPrimaryKey constraintName=CONSTRAINT_OFFL_CL_SES_P...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('3.3.0','keycloak','META-INF/jpa-changelog-3.3.0.xml','2026-11-20 05:31:03',44,'EXECUTED','9:d48d6da5c6ccf667807f633fe489ce88','addColumn tableName=USER_ENTITY','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('authz-3.4.0.CR1-resource-server-pk-change-part1','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-20 05:31:03',45,'EXECUTED','9:dde36f7973e80d71fceee683bc5d2951','addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_RESOURCE; addColumn tableName=RESOURCE_SERVER_SCOPE','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('authz-3.4.0.CR1-resource-server-pk-change-part2-KEYCLOAK-6095','hmlnarik@redhat.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-20 05:31:03',46,'EXECUTED','9:b855e9b0a406b34fa323235a0cf4f640','customChange','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('authz-3.4.0.CR1-resource-server-pk-change-part3-fixed','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-20 05:31:03',47,'MARK_RAN','9:51abbacd7b416c50c4421a8cabf7927e','dropIndex indexName=IDX_RES_SERV_POL_RES_SERV, tableName=RESOURCE_SERVER_POLICY; dropIndex indexName=IDX_RES_SRV_RES_RES_SRV, tableName=RESOURCE_SERVER_RESOURCE; dropIndex indexName=IDX_RES_SRV_SCOPE_RES_SRV, tableName=RESOURCE_SERVER_SCOPE','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('authz-3.4.0.CR1-resource-server-pk-change-part3-fixed-nodropindex','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-20 05:31:03',48,'EXECUTED','9:bdc99e567b3398bac83263d375aad143','addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_POLICY; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, tableName=RESOURCE_SERVER_RESOURCE; addNotNullConstraint columnName=RESOURCE_SERVER_CLIENT_ID, ...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('authn-3.4.0.CR1-refresh-token-max-reuse','glavoie@gmail.com','META-INF/jpa-changelog-authz-3.4.0.CR1.xml','2026-11-20 05:31:03',49,'EXECUTED','9:d198654156881c46bfba39abd7769e69','addColumn tableName=REALM','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('3.4.0','keycloak','META-INF/jpa-changelog-3.4.0.xml','2026-11-20 05:31:04',50,'EXECUTED','9:cfdd8736332ccdd72c5256ccb42335db','addPrimaryKey constraintName=CONSTRAINT_REALM_DEFAULT_ROLES, tableName=REALM_DEFAULT_ROLES; addPrimaryKey constraintName=CONSTRAINT_COMPOSITE_ROLE, tableName=COMPOSITE_ROLE; addPrimaryKey constraintName=CONSTR_REALM_DEFAULT_GROUPS, tableName=REALM...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('3.4.0-KEYCLOAK-5230','hmlnarik@redhat.com','META-INF/jpa-changelog-3.4.0.xml','2026-11-20 05:31:04',51,'EXECUTED','9:7c84de3d9bd84d7f077607c1a4dcb714','createIndex indexName=IDX_FU_ATTRIBUTE, tableName=FED_USER_ATTRIBUTE; createIndex indexName=IDX_FU_CONSENT, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CONSENT_RU, tableName=FED_USER_CONSENT; createIndex indexName=IDX_FU_CREDENTIAL, t...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('3.4.1','psilva@redhat.com','META-INF/jpa-changelog-3.4.1.xml','2026-11-20 05:31:04',52,'EXECUTED','9:5a6bb36cbefb6a9d6928452c0852af2d','modifyDataType columnName=VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('3.4.2','keycloak','META-INF/jpa-changelog-3.4.2.xml','2026-11-20 05:31:04',53,'EXECUTED','9:8f23e334dbc59f82e0a328373ca6ced0','update tableName=REALM','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('3.4.2-KEYCLOAK-5172','mkanis@redhat.com','META-INF/jpa-changelog-3.4.2.xml','2026-11-20 05:31:04',54,'EXECUTED','9:9156214268f09d970cdf0e1564d866af','update tableName=CLIENT','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('4.0.0-KEYCLOAK-6335','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-20 05:31:04',55,'EXECUTED','9:db806613b1ed154826c02610b7dbdf74','createTable tableName=CLIENT_AUTH_FLOW_BINDINGS; addPrimaryKey constraintName=C_CLI_FLOW_BIND, tableName=CLIENT_AUTH_FLOW_BINDINGS','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('4.0.0-CLEANUP-UNUSED-TABLE','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-20 05:31:04',56,'EXECUTED','9:229a041fb72d5beac76bb94a5fa709de','dropTable tableName=CLIENT_IDENTITY_PROV_MAPPING','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('4.0.0-KEYCLOAK-6228','bburke@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-20 05:31:04',57,'EXECUTED','9:079899dade9c1e683f26b2aa9ca6ff04','dropUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHOGM8UEWRT, tableName=USER_CONSENT; dropNotNullConstraint columnName=CLIENT_ID, tableName=USER_CONSENT; addColumn tableName=USER_CONSENT; addUniqueConstraint constraintName=UK_JKUWUVD56ONTGSUHO...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('4.0.0-KEYCLOAK-5579-fixed','mposolda@redhat.com','META-INF/jpa-changelog-4.0.0.xml','2026-11-20 05:31:06',58,'EXECUTED','9:139b79bcbbfe903bb1c2d2a4dbf001d9','dropForeignKeyConstraint baseTableName=CLIENT_TEMPLATE_ATTRIBUTES, constraintName=FK_CL_TEMPL_ATTR_TEMPL; renameTable newTableName=CLIENT_SCOPE_ATTRIBUTES, oldTableName=CLIENT_TEMPLATE_ATTRIBUTES; renameColumn newColumnName=SCOPE_ID, oldColumnName...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('authz-4.0.0.CR1','psilva@redhat.com','META-INF/jpa-changelog-authz-4.0.0.CR1.xml','2026-11-20 05:31:06',59,'EXECUTED','9:b55738ad889860c625ba2bf483495a04','createTable tableName=RESOURCE_SERVER_PERM_TICKET; addPrimaryKey constraintName=CONSTRAINT_FAPMT, tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRHO213XCX4WNKOG82SSPMT...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('authz-4.0.0.Beta3','psilva@redhat.com','META-INF/jpa-changelog-authz-4.0.0.Beta3.xml','2026-11-20 05:31:06',60,'EXECUTED','9:e0057eac39aa8fc8e09ac6cfa4ae15fe','addColumn tableName=RESOURCE_SERVER_POLICY; addColumn tableName=RESOURCE_SERVER_PERM_TICKET; addForeignKeyConstraint baseTableName=RESOURCE_SERVER_PERM_TICKET, constraintName=FK_FRSRPO2128CX4WNKOG82SSRFY, referencedTableName=RESOURCE_SERVER_POLICY','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('authz-4.2.0.Final','mhajas@redhat.com','META-INF/jpa-changelog-authz-4.2.0.Final.xml','2026-11-20 05:31:06',61,'EXECUTED','9:42a33806f3a0443fe0e7feeec821326c','createTable tableName=RESOURCE_URIS; addForeignKeyConstraint baseTableName=RESOURCE_URIS, constraintName=FK_RESOURCE_SERVER_URIS, referencedTableName=RESOURCE_SERVER_RESOURCE; customChange; dropColumn columnName=URI, tableName=RESOURCE_SERVER_RESO...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('authz-4.2.0.Final-KEYCLOAK-9944','hmlnarik@redhat.com','META-INF/jpa-changelog-authz-4.2.0.Final.xml','2026-11-20 05:31:06',62,'EXECUTED','9:9968206fca46eecc1f51db9c024bfe56','addPrimaryKey constraintName=CONSTRAINT_RESOUR_URIS_PK, tableName=RESOURCE_URIS','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('4.2.0-KEYCLOAK-6313','wadahiro@gmail.com','META-INF/jpa-changelog-4.2.0.xml','2026-11-20 05:31:06',63,'EXECUTED','9:92143a6daea0a3f3b8f598c97ce55c3d','addColumn tableName=REQUIRED_ACTION_PROVIDER','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('4.3.0-KEYCLOAK-7984','wadahiro@gmail.com','META-INF/jpa-changelog-4.3.0.xml','2026-11-20 05:31:06',64,'EXECUTED','9:82bab26a27195d889fb0429003b18f40','update tableName=REQUIRED_ACTION_PROVIDER','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('4.6.0-KEYCLOAK-7950','psilva@redhat.com','META-INF/jpa-changelog-4.6.0.xml','2026-11-20 05:31:06',65,'EXECUTED','9:e590c88ddc0b38b0ae4249bbfcb5abc3','update tableName=RESOURCE_SERVER_RESOURCE','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('4.6.0-KEYCLOAK-8377','keycloak','META-INF/jpa-changelog-4.6.0.xml','2026-11-20 05:31:06',66,'EXECUTED','9:5c1f475536118dbdc38d5d7977950cc0','createTable tableName=ROLE_ATTRIBUTE; addPrimaryKey constraintName=CONSTRAINT_ROLE_ATTRIBUTE_PK, tableName=ROLE_ATTRIBUTE; addForeignKeyConstraint baseTableName=ROLE_ATTRIBUTE, constraintName=FK_ROLE_ATTRIBUTE_ID, referencedTableName=KEYCLOAK_ROLE...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('4.6.0-KEYCLOAK-8555','gideonray@gmail.com','META-INF/jpa-changelog-4.6.0.xml','2026-11-20 05:31:06',67,'EXECUTED','9:e7c9f5f9c4d67ccbbcc215440c718a17','createIndex indexName=IDX_COMPONENT_PROVIDER_TYPE, tableName=COMPONENT','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('4.7.0-KEYCLOAK-1267','sguilhen@redhat.com','META-INF/jpa-changelog-4.7.0.xml','2026-11-20 05:31:06',68,'EXECUTED','9:88e0bfdda924690d6f4e430c53447dd5','addColumn tableName=REALM','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('4.7.0-KEYCLOAK-7275','keycloak','META-INF/jpa-changelog-4.7.0.xml','2026-11-20 05:31:06',69,'EXECUTED','9:f53177f137e1c46b6a88c59ec1cb5218','renameColumn newColumnName=CREATED_ON, oldColumnName=LAST_SESSION_REFRESH, tableName=OFFLINE_USER_SESSION; addNotNullConstraint columnName=CREATED_ON, tableName=OFFLINE_USER_SESSION; addColumn tableName=OFFLINE_USER_SESSION; customChange; createIn...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('4.8.0-KEYCLOAK-8835','sguilhen@redhat.com','META-INF/jpa-changelog-4.8.0.xml','2026-11-20 05:31:06',70,'EXECUTED','9:a74d33da4dc42a37ec27121580d1459f','addNotNullConstraint columnName=SSO_MAX_LIFESPAN_REMEMBER_ME, tableName=REALM; addNotNullConstraint columnName=SSO_IDLE_TIMEOUT_REMEMBER_ME, tableName=REALM','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('authz-7.0.0-KEYCLOAK-10443','psilva@redhat.com','META-INF/jpa-changelog-authz-7.0.0.xml','2026-11-20 05:31:06',71,'EXECUTED','9:fd4ade7b90c3b67fae0bfcfcb42dfb5f','addColumn tableName=RESOURCE_SERVER','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('8.0.0-adding-credential-columns','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-20 05:31:06',72,'EXECUTED','9:aa072ad090bbba210d8f18781b8cebf4','addColumn tableName=CREDENTIAL; addColumn tableName=FED_USER_CREDENTIAL','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('8.0.0-updating-credential-data-not-oracle-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-20 05:31:06',73,'EXECUTED','9:1ae6be29bab7c2aa376f6983b932be37','update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('8.0.0-updating-credential-data-oracle-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-20 05:31:06',74,'MARK_RAN','9:14706f286953fc9a25286dbd8fb30d97','update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL; update tableName=FED_USER_CREDENTIAL','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('8.0.0-credential-cleanup-fixed','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-20 05:31:06',75,'EXECUTED','9:2b9cc12779be32c5b40e2e67711a218b','dropDefaultValue columnName=COUNTER, tableName=CREDENTIAL; dropDefaultValue columnName=DIGITS, tableName=CREDENTIAL; dropDefaultValue columnName=PERIOD, tableName=CREDENTIAL; dropDefaultValue columnName=ALGORITHM, tableName=CREDENTIAL; dropColumn ...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('8.0.0-resource-tag-support','keycloak','META-INF/jpa-changelog-8.0.0.xml','2026-11-20 05:31:06',76,'EXECUTED','9:91fa186ce7a5af127a2d7a91ee083cc5','addColumn tableName=MIGRATION_MODEL; createIndex indexName=IDX_UPDATE_TIME, tableName=MIGRATION_MODEL','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('9.0.0-always-display-client','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-20 05:31:06',77,'EXECUTED','9:6335e5c94e83a2639ccd68dd24e2e5ad','addColumn tableName=CLIENT','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('9.0.0-drop-constraints-for-column-increase','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-20 05:31:06',78,'MARK_RAN','9:6bdb5658951e028bfe16fa0a8228b530','dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5PMT, tableName=RESOURCE_SERVER_PERM_TICKET; dropUniqueConstraint constraintName=UK_FRSR6T700S9V50BU18WS5HA6, tableName=RESOURCE_SERVER_RESOURCE; dropPrimaryKey constraintName=CONSTRAINT_O...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('9.0.0-increase-column-size-federated-fk','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-20 05:31:07',79,'EXECUTED','9:d5bc15a64117ccad481ce8792d4c608f','modifyDataType columnName=CLIENT_ID, tableName=FED_USER_CONSENT; modifyDataType columnName=CLIENT_REALM_CONSTRAINT, tableName=KEYCLOAK_ROLE; modifyDataType columnName=OWNER, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=CLIENT_ID, ta...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('9.0.0-recreate-constraints-after-column-increase','keycloak','META-INF/jpa-changelog-9.0.0.xml','2026-11-20 05:31:07',80,'MARK_RAN','9:077cba51999515f4d3e7ad5619ab592c','addNotNullConstraint columnName=CLIENT_ID, tableName=OFFLINE_CLIENT_SESSION; addNotNullConstraint columnName=OWNER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNullConstraint columnName=REQUESTER, tableName=RESOURCE_SERVER_PERM_TICKET; addNotNull...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('9.0.1-add-index-to-client.client_id','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-20 05:31:07',81,'EXECUTED','9:be969f08a163bf47c6b9e9ead8ac2afb','createIndex indexName=IDX_CLIENT_ID, tableName=CLIENT','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('9.0.1-KEYCLOAK-12579-drop-constraints','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-20 05:31:07',82,'MARK_RAN','9:6d3bb4408ba5a72f39bd8a0b301ec6e3','dropUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('9.0.1-KEYCLOAK-12579-add-not-null-constraint','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-20 05:31:07',83,'EXECUTED','9:966bda61e46bebf3cc39518fbed52fa7','addNotNullConstraint columnName=PARENT_GROUP, tableName=KEYCLOAK_GROUP','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('9.0.1-KEYCLOAK-12579-recreate-constraints','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-20 05:31:07',84,'MARK_RAN','9:8dcac7bdf7378e7d823cdfddebf72fda','addUniqueConstraint constraintName=SIBLING_NAMES, tableName=KEYCLOAK_GROUP','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('9.0.1-add-index-to-events','keycloak','META-INF/jpa-changelog-9.0.1.xml','2026-11-20 05:31:07',85,'EXECUTED','9:7d93d602352a30c0c317e6a609b56599','createIndex indexName=IDX_EVENT_TIME, tableName=EVENT_ENTITY','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('map-remove-ri','keycloak','META-INF/jpa-changelog-11.0.0.xml','2026-11-20 05:31:07',86,'EXECUTED','9:71c5969e6cdd8d7b6f47cebc86d37627','dropForeignKeyConstraint baseTableName=REALM, constraintName=FK_TRAF444KK6QRKMS7N56AIWQ5Y; dropForeignKeyConstraint baseTableName=KEYCLOAK_ROLE, constraintName=FK_KJHO5LE2C0RAL09FL8CM9WFW9','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('map-remove-ri','keycloak','META-INF/jpa-changelog-12.0.0.xml','2026-11-20 05:31:07',87,'EXECUTED','9:a9ba7d47f065f041b7da856a81762021','dropForeignKeyConstraint baseTableName=REALM_DEFAULT_GROUPS, constraintName=FK_DEF_GROUPS_GROUP; dropForeignKeyConstraint baseTableName=REALM_DEFAULT_ROLES, constraintName=FK_H4WPD7W4HSOOLNI3H0SW7BTJE; dropForeignKeyConstraint baseTableName=CLIENT...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('12.1.0-add-realm-localization-table','keycloak','META-INF/jpa-changelog-12.0.0.xml','2026-11-20 05:31:07',88,'EXECUTED','9:fffabce2bc01e1a8f5110d5278500065','createTable tableName=REALM_LOCALIZATIONS; addPrimaryKey tableName=REALM_LOCALIZATIONS','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('default-roles','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:31:07',89,'EXECUTED','9:fa8a5b5445e3857f4b010bafb5009957','addColumn tableName=REALM; customChange','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('default-roles-cleanup','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:31:07',90,'EXECUTED','9:67ac3241df9a8582d591c5ed87125f39','dropTable tableName=REALM_DEFAULT_ROLES; dropTable tableName=CLIENT_DEFAULT_ROLES','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('13.0.0-KEYCLOAK-16844','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:31:07',91,'EXECUTED','9:ad1194d66c937e3ffc82386c050ba089','createIndex indexName=IDX_OFFLINE_USS_PRELOAD, tableName=OFFLINE_USER_SESSION','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('map-remove-ri-13.0.0','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:31:07',92,'EXECUTED','9:d9be619d94af5a2f5d07b9f003543b91','dropForeignKeyConstraint baseTableName=DEFAULT_CLIENT_SCOPE, constraintName=FK_R_DEF_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SCOPE_CLIENT, constraintName=FK_C_CLI_SCOPE_SCOPE; dropForeignKeyConstraint baseTableName=CLIENT_SC...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('13.0.0-KEYCLOAK-17992-drop-constraints','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:31:07',93,'MARK_RAN','9:544d201116a0fcc5a5da0925fbbc3bde','dropPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CLSCOPE_CL, tableName=CLIENT_SCOPE_CLIENT; dropIndex indexName=IDX_CL_CLSCOPE, tableName=CLIENT_SCOPE_CLIENT','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('13.0.0-increase-column-size-federated','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:31:07',94,'EXECUTED','9:43c0c1055b6761b4b3e89de76d612ccf','modifyDataType columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; modifyDataType columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('13.0.0-KEYCLOAK-17992-recreate-constraints','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:31:07',95,'MARK_RAN','9:8bd711fd0330f4fe980494ca43ab1139','addNotNullConstraint columnName=CLIENT_ID, tableName=CLIENT_SCOPE_CLIENT; addNotNullConstraint columnName=SCOPE_ID, tableName=CLIENT_SCOPE_CLIENT; addPrimaryKey constraintName=C_CLI_SCOPE_BIND, tableName=CLIENT_SCOPE_CLIENT; createIndex indexName=...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('json-string-accomodation-fixed','keycloak','META-INF/jpa-changelog-13.0.0.xml','2026-11-20 05:31:07',96,'EXECUTED','9:e07d2bc0970c348bb06fb63b1f82ddbf','addColumn tableName=REALM_ATTRIBUTE; update tableName=REALM_ATTRIBUTE; dropColumn columnName=VALUE, tableName=REALM_ATTRIBUTE; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=REALM_ATTRIBUTE','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('14.0.0-KEYCLOAK-11019','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:31:07',97,'EXECUTED','9:24fb8611e97f29989bea412aa38d12b7','createIndex indexName=IDX_OFFLINE_CSS_PRELOAD, tableName=OFFLINE_CLIENT_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USER, tableName=OFFLINE_USER_SESSION; createIndex indexName=IDX_OFFLINE_USS_BY_USERSESS, tableName=OFFLINE_USER_SESSION','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('14.0.0-KEYCLOAK-18286','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:31:07',98,'MARK_RAN','9:259f89014ce2506ee84740cbf7163aa7','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('14.0.0-KEYCLOAK-18286-revert','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:31:07',99,'MARK_RAN','9:04baaf56c116ed19951cbc2cca584022','dropIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('14.0.0-KEYCLOAK-18286-supported-dbs','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:31:07',100,'EXECUTED','9:bd2bd0fc7768cf0845ac96a8786fa735','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('14.0.0-KEYCLOAK-18286-unsupported-dbs','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:31:07',101,'MARK_RAN','9:d3d977031d431db16e2c181ce49d73e9','createIndex indexName=IDX_CLIENT_ATT_BY_NAME_VALUE, tableName=CLIENT_ATTRIBUTES','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('KEYCLOAK-17267-add-index-to-user-attributes','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:31:07',102,'EXECUTED','9:0b305d8d1277f3a89a0a53a659ad274c','createIndex indexName=IDX_USER_ATTRIBUTE_NAME, tableName=USER_ATTRIBUTE','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('KEYCLOAK-18146-add-saml-art-binding-identifier','keycloak','META-INF/jpa-changelog-14.0.0.xml','2026-11-20 05:31:07',103,'EXECUTED','9:2c374ad2cdfe20e2905a84c8fac48460','customChange','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('15.0.0-KEYCLOAK-18467','keycloak','META-INF/jpa-changelog-15.0.0.xml','2026-11-20 05:31:07',104,'EXECUTED','9:47a760639ac597360a8219f5b768b4de','addColumn tableName=REALM_LOCALIZATIONS; update tableName=REALM_LOCALIZATIONS; dropColumn columnName=TEXTS, tableName=REALM_LOCALIZATIONS; renameColumn newColumnName=TEXTS, oldColumnName=TEXTS_NEW, tableName=REALM_LOCALIZATIONS; addNotNullConstrai...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('17.0.0-9562','keycloak','META-INF/jpa-changelog-17.0.0.xml','2026-11-20 05:31:07',105,'EXECUTED','9:a6272f0576727dd8cad2522335f5d99e','createIndex indexName=IDX_USER_SERVICE_ACCOUNT, tableName=USER_ENTITY','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('18.0.0-10625-IDX_ADMIN_EVENT_TIME','keycloak','META-INF/jpa-changelog-18.0.0.xml','2026-11-20 05:31:07',106,'EXECUTED','9:015479dbd691d9cc8669282f4828c41d','createIndex indexName=IDX_ADMIN_EVENT_TIME, tableName=ADMIN_EVENT_ENTITY','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('19.0.0-10135','keycloak','META-INF/jpa-changelog-19.0.0.xml','2026-11-20 05:31:07',107,'EXECUTED','9:9518e495fdd22f78ad6425cc30630221','customChange','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('20.0.0-12964-supported-dbs','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-20 05:31:07',108,'EXECUTED','9:f2e1331a71e0aa85e5608fe42f7f681c','createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('20.0.0-12964-unsupported-dbs','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-20 05:31:07',109,'MARK_RAN','9:1a6fcaa85e20bdeae0a9ce49b41946a5','createIndex indexName=IDX_GROUP_ATT_BY_NAME_VALUE, tableName=GROUP_ATTRIBUTE','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('client-attributes-string-accomodation-fixed','keycloak','META-INF/jpa-changelog-20.0.0.xml','2026-11-20 05:31:07',110,'EXECUTED','9:3f332e13e90739ed0c35b0b25b7822ca','addColumn tableName=CLIENT_ATTRIBUTES; update tableName=CLIENT_ATTRIBUTES; dropColumn columnName=VALUE, tableName=CLIENT_ATTRIBUTES; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=CLIENT_ATTRIBUTES','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('21.0.2-17277','keycloak','META-INF/jpa-changelog-21.0.2.xml','2026-11-20 05:31:07',111,'EXECUTED','9:7ee1f7a3fb8f5588f171fb9a6ab623c0','customChange','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('21.1.0-19404','keycloak','META-INF/jpa-changelog-21.1.0.xml','2026-11-20 05:31:07',112,'EXECUTED','9:3d7e830b52f33676b9d64f7f2b2ea634','modifyDataType columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=LOGIC, tableName=RESOURCE_SERVER_POLICY; modifyDataType columnName=POLICY_ENFORCE_MODE, tableName=RESOURCE_SERVER','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('21.1.0-19404-2','keycloak','META-INF/jpa-changelog-21.1.0.xml','2026-11-20 05:31:07',113,'MARK_RAN','9:627d032e3ef2c06c0e1f73d2ae25c26c','addColumn tableName=RESOURCE_SERVER_POLICY; update tableName=RESOURCE_SERVER_POLICY; dropColumn columnName=DECISION_STRATEGY, tableName=RESOURCE_SERVER_POLICY; renameColumn newColumnName=DECISION_STRATEGY, oldColumnName=DECISION_STRATEGY_NEW, tabl...','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('22.0.0-17484-updated','keycloak','META-INF/jpa-changelog-22.0.0.xml','2026-11-20 05:31:07',114,'EXECUTED','9:90af0bfd30cafc17b9f4d6eccd92b8b3','customChange','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('22.0.5-24031','keycloak','META-INF/jpa-changelog-22.0.0.xml','2026-11-20 05:31:07',115,'MARK_RAN','9:a60d2d7b315ec2d3eba9e2f145f9df28','customChange','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('23.0.0-12062','keycloak','META-INF/jpa-changelog-23.0.0.xml','2026-11-20 05:31:07',116,'EXECUTED','9:2168fbe728fec46ae9baf15bf80927b8','addColumn tableName=COMPONENT_CONFIG; update tableName=COMPONENT_CONFIG; dropColumn columnName=VALUE, tableName=COMPONENT_CONFIG; renameColumn newColumnName=VALUE, oldColumnName=VALUE_NEW, tableName=COMPONENT_CONFIG','',NULL,'4.23.2',NULL,NULL,'5152653457'),
('23.0.0-17258','keycloak','META-INF/jpa-changelog-23.0.0.xml','2026-11-20 05:31:07',117,'EXECUTED','9:36506d679a83bbfda85a27ea1864dca8','addColumn tableName=EVENT_ENTITY','',NULL,'4.23.2',NULL,NULL,'5152653457');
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
  `LOCKED` bit(1) NOT NULL,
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
(1,0x00,NULL,NULL),
(1000,0x00,NULL,NULL),
(1001,0x00,NULL,NULL);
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
  `DEFAULT_SCOPE` bit(1) NOT NULL DEFAULT b'0',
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
('45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','35435cfa-1c80-42da-91aa-7d6024fb5993',0x01),
('45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','3aaf7e24-fa11-408a-96a8-99ed685e0c3e',0x01),
('45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','9e18aac0-0d6c-40ff-8a3c-caf3dac93d75',0x00),
('45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','bfa11e3c-7fb8-40a3-b0a3-a0ab7994ebae',0x01),
('45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','c0ffe17b-f2b0-478e-b2bd-b128debe2d8d',0x01),
('45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','c5f7af68-0569-447b-bf02-c57e73fc09ba',0x00),
('45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','c741985c-d234-4bbf-a63f-193d389df5ef',0x01),
('45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','de84ea23-0329-4ef0-b169-951922d459ea',0x01),
('45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','f3d2eae7-3f1e-4714-9953-1839c116418e',0x00),
('45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','f5c35e7d-e45f-4a6e-afa1-a3ff0da064a2',0x00);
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
  PRIMARY KEY (`ID`),
  KEY `IDX_FU_ATTRIBUTE` (`USER_ID`,`REALM_ID`,`NAME`)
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
  `CLIENT_ROLE` bit(1) DEFAULT NULL,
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
('12821464-b0ea-4405-9948-c824e8072ce7','9ff32bcf-a496-40a3-8e9f-97f824fc9079',0x01,'${role_manage-authorization}','manage-authorization','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','9ff32bcf-a496-40a3-8e9f-97f824fc9079',NULL),
('12a0d8b6-21d0-4554-a3f3-9b190070f639','9ff32bcf-a496-40a3-8e9f-97f824fc9079',0x01,'${role_query-groups}','query-groups','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','9ff32bcf-a496-40a3-8e9f-97f824fc9079',NULL),
('138e0723-4ba8-4aad-9f82-a8da7cb6bd9c','9ff32bcf-a496-40a3-8e9f-97f824fc9079',0x01,'${role_query-users}','query-users','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','9ff32bcf-a496-40a3-8e9f-97f824fc9079',NULL),
('1532e4cb-6eb0-48cd-89c3-595095875574','9ff32bcf-a496-40a3-8e9f-97f824fc9079',0x01,'${role_view-authorization}','view-authorization','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','9ff32bcf-a496-40a3-8e9f-97f824fc9079',NULL),
('1a6e07d2-b54b-4ec1-abf1-adb3aee62746','9ff32bcf-a496-40a3-8e9f-97f824fc9079',0x01,'${role_manage-users}','manage-users','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','9ff32bcf-a496-40a3-8e9f-97f824fc9079',NULL),
('283869b4-c88d-4ccc-b384-281a65869382','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',0x00,'${role_admin}','admin','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',NULL,NULL),
('3114df80-5a47-4ec8-a48a-6b1f28151e9d','880cb227-18b1-4f28-8301-db9eb0b7c6ab',0x01,'${role_manage-account-links}','manage-account-links','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','880cb227-18b1-4f28-8301-db9eb0b7c6ab',NULL),
('348111ab-fa56-45a0-be2a-26011918ae6a','880cb227-18b1-4f28-8301-db9eb0b7c6ab',0x01,'${role_delete-account}','delete-account','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','880cb227-18b1-4f28-8301-db9eb0b7c6ab',NULL),
('36f1180c-8f95-4717-bafc-b05096363f04','99aa4be5-27c1-4148-9f95-f423f6c2d350',0x01,'${role_read-token}','read-token','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','99aa4be5-27c1-4148-9f95-f423f6c2d350',NULL),
('36fc2d77-1231-4b15-bc74-105bb3299c4d','9ff32bcf-a496-40a3-8e9f-97f824fc9079',0x01,'${role_view-events}','view-events','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','9ff32bcf-a496-40a3-8e9f-97f824fc9079',NULL),
('3ca58bec-5a27-434d-9f49-d2a33682f20d','9ff32bcf-a496-40a3-8e9f-97f824fc9079',0x01,'${role_impersonation}','impersonation','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','9ff32bcf-a496-40a3-8e9f-97f824fc9079',NULL),
('4aa4efa1-93c8-4581-8a1b-ac91a47b63b3','9ff32bcf-a496-40a3-8e9f-97f824fc9079',0x01,'${role_manage-events}','manage-events','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','9ff32bcf-a496-40a3-8e9f-97f824fc9079',NULL),
('4f2f1d32-8252-4497-92b7-aded9ac72864','9ff32bcf-a496-40a3-8e9f-97f824fc9079',0x01,'${role_manage-realm}','manage-realm','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','9ff32bcf-a496-40a3-8e9f-97f824fc9079',NULL),
('580d343b-93c8-4d94-a605-47769f8ee2fb','9ff32bcf-a496-40a3-8e9f-97f824fc9079',0x01,'${role_query-clients}','query-clients','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','9ff32bcf-a496-40a3-8e9f-97f824fc9079',NULL),
('627de2e1-a4eb-49c3-9d63-ba16163962ef','9ff32bcf-a496-40a3-8e9f-97f824fc9079',0x01,'${role_manage-identity-providers}','manage-identity-providers','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','9ff32bcf-a496-40a3-8e9f-97f824fc9079',NULL),
('652df54d-cb38-4c19-ba14-afabafb5c6bf','880cb227-18b1-4f28-8301-db9eb0b7c6ab',0x01,'${role_manage-consent}','manage-consent','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','880cb227-18b1-4f28-8301-db9eb0b7c6ab',NULL),
('6bfa157d-62da-4909-bcda-fba0f87d9d58','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',0x00,'${role_default-roles}','default-roles-master','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',NULL,NULL),
('7140183d-f5d7-4b13-bcab-b117b624d0c4','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',0x00,'${role_uma_authorization}','uma_authorization','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',NULL,NULL),
('74645326-c8f6-4f5f-81f3-6e609fe5c4cb','9ff32bcf-a496-40a3-8e9f-97f824fc9079',0x01,'${role_view-clients}','view-clients','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','9ff32bcf-a496-40a3-8e9f-97f824fc9079',NULL),
('74ac8af7-a43b-40e2-b6d8-b59b70005ed4','9ff32bcf-a496-40a3-8e9f-97f824fc9079',0x01,'${role_query-realms}','query-realms','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','9ff32bcf-a496-40a3-8e9f-97f824fc9079',NULL),
('762209fe-b329-4541-bb23-178aed139700','880cb227-18b1-4f28-8301-db9eb0b7c6ab',0x01,'${role_view-groups}','view-groups','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','880cb227-18b1-4f28-8301-db9eb0b7c6ab',NULL),
('80dabcd3-44ba-4d1f-b19d-0447b5312819','880cb227-18b1-4f28-8301-db9eb0b7c6ab',0x01,'${role_manage-account}','manage-account','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','880cb227-18b1-4f28-8301-db9eb0b7c6ab',NULL),
('8acecd4e-1fb6-4363-8f18-e8b5a8d63381','9ff32bcf-a496-40a3-8e9f-97f824fc9079',0x01,'${role_view-users}','view-users','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','9ff32bcf-a496-40a3-8e9f-97f824fc9079',NULL),
('9706ca2b-7f1d-405c-afbf-c04663700512','9ff32bcf-a496-40a3-8e9f-97f824fc9079',0x01,'${role_create-client}','create-client','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','9ff32bcf-a496-40a3-8e9f-97f824fc9079',NULL),
('a4caddcc-db72-4018-953d-58263b573f5e','9ff32bcf-a496-40a3-8e9f-97f824fc9079',0x01,'${role_manage-clients}','manage-clients','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','9ff32bcf-a496-40a3-8e9f-97f824fc9079',NULL),
('b19b1a63-c6bf-41a2-bb31-c4d3072c56c7','880cb227-18b1-4f28-8301-db9eb0b7c6ab',0x01,'${role_view-applications}','view-applications','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','880cb227-18b1-4f28-8301-db9eb0b7c6ab',NULL),
('b78a44b5-f7f7-4f7d-8028-1fa3562d773e','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',0x00,'${role_offline-access}','offline_access','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',NULL,NULL),
('e0380da9-9a00-4396-95d0-1a98312c9175','9ff32bcf-a496-40a3-8e9f-97f824fc9079',0x01,'${role_view-realm}','view-realm','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','9ff32bcf-a496-40a3-8e9f-97f824fc9079',NULL),
('e5bac978-acf8-456e-ae85-1e4cd18fa0ff','880cb227-18b1-4f28-8301-db9eb0b7c6ab',0x01,'${role_view-profile}','view-profile','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','880cb227-18b1-4f28-8301-db9eb0b7c6ab',NULL),
('e7da267f-12ba-4274-987a-1f6da7b9fbf1','9ff32bcf-a496-40a3-8e9f-97f824fc9079',0x01,'${role_view-identity-providers}','view-identity-providers','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','9ff32bcf-a496-40a3-8e9f-97f824fc9079',NULL),
('e7fc2d85-2869-436f-ab16-1f95f6524757','880cb227-18b1-4f28-8301-db9eb0b7c6ab',0x01,'${role_view-consent}','view-consent','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','880cb227-18b1-4f28-8301-db9eb0b7c6ab',NULL),
('f426b2e7-207b-4779-9f15-c1fc06e5c02b','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',0x00,'${role_create-realm}','create-realm','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',NULL,NULL);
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
('dzwsz','23.0.7',1795152668);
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
('0721009b-1464-4682-a94d-b36b590101ee','client roles','openid-connect','oidc-usermodel-client-role-mapper',NULL,'bfa11e3c-7fb8-40a3-b0a3-a0ab7994ebae'),
('1e80f15f-7e9e-4313-8c3f-e2206506cd06','phone number','openid-connect','oidc-usermodel-attribute-mapper',NULL,'9e18aac0-0d6c-40ff-8a3c-caf3dac93d75'),
('278ebc2d-6747-4280-8fcf-4ea5e8990780','address','openid-connect','oidc-address-mapper',NULL,'c5f7af68-0569-447b-bf02-c57e73fc09ba'),
('35540e84-29e4-42a2-b8cf-817bad5d1715','profile','openid-connect','oidc-usermodel-attribute-mapper',NULL,'3aaf7e24-fa11-408a-96a8-99ed685e0c3e'),
('3d536bca-c45b-4f14-bf9f-21be6c0471eb','birthdate','openid-connect','oidc-usermodel-attribute-mapper',NULL,'3aaf7e24-fa11-408a-96a8-99ed685e0c3e'),
('44d17c43-6632-403f-8b23-dae3c8f43c0b','given name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'3aaf7e24-fa11-408a-96a8-99ed685e0c3e'),
('453d8f40-dfb4-4d86-bbd1-1bf9f663970a','username','openid-connect','oidc-usermodel-attribute-mapper',NULL,'3aaf7e24-fa11-408a-96a8-99ed685e0c3e'),
('6164ddde-86b4-471c-96df-1cc349442a37','allowed web origins','openid-connect','oidc-allowed-origins-mapper',NULL,'35435cfa-1c80-42da-91aa-7d6024fb5993'),
('680cb1dd-e20e-405a-830b-bfced29ef607','groups','openid-connect','oidc-usermodel-realm-role-mapper',NULL,'f5c35e7d-e45f-4a6e-afa1-a3ff0da064a2'),
('6daa0bb7-445f-4b91-9145-3a7183a40625','role list','saml','saml-role-list-mapper',NULL,'de84ea23-0329-4ef0-b169-951922d459ea'),
('74ab064c-36dd-4e5a-9ac2-7c0350c310e7','audience resolve','openid-connect','oidc-audience-resolve-mapper',NULL,'bfa11e3c-7fb8-40a3-b0a3-a0ab7994ebae'),
('7df0e965-954b-4ddb-b85b-95ddbbab7930','realm roles','openid-connect','oidc-usermodel-realm-role-mapper',NULL,'bfa11e3c-7fb8-40a3-b0a3-a0ab7994ebae'),
('899ec0e4-f063-4761-9d1d-d878f40693d6','phone number verified','openid-connect','oidc-usermodel-attribute-mapper',NULL,'9e18aac0-0d6c-40ff-8a3c-caf3dac93d75'),
('8c85ee08-f1aa-4f15-a06d-a90ccd6a8075','acr loa level','openid-connect','oidc-acr-mapper',NULL,'c0ffe17b-f2b0-478e-b2bd-b128debe2d8d'),
('92f3a4b3-49d5-4126-9a6f-84ad0626c507','gender','openid-connect','oidc-usermodel-attribute-mapper',NULL,'3aaf7e24-fa11-408a-96a8-99ed685e0c3e'),
('9881e482-cc6d-4ac2-b23c-7332c50e6b24','website','openid-connect','oidc-usermodel-attribute-mapper',NULL,'3aaf7e24-fa11-408a-96a8-99ed685e0c3e'),
('a10d2de7-172e-4c66-819f-8fc235e119d7','updated at','openid-connect','oidc-usermodel-attribute-mapper',NULL,'3aaf7e24-fa11-408a-96a8-99ed685e0c3e'),
('b0fee2d1-da4e-49ba-ae5a-25403ffca46a','audience resolve','openid-connect','oidc-audience-resolve-mapper','10b1e861-ad0d-4406-89b0-9c9a389c67a6',NULL),
('ba066341-a721-4c2f-b510-0489f740e3e0','locale','openid-connect','oidc-usermodel-attribute-mapper','02684e87-6b88-4dad-88bf-4ff3c5d5f466',NULL),
('be3464d2-a938-4161-a7b6-57ce3cb1fc8c','upn','openid-connect','oidc-usermodel-attribute-mapper',NULL,'f5c35e7d-e45f-4a6e-afa1-a3ff0da064a2'),
('cf69bc4a-2e6c-499c-8cf0-744f8e13183d','middle name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'3aaf7e24-fa11-408a-96a8-99ed685e0c3e'),
('dd8a28fc-a37b-4364-ad4c-f33fecdc9c46','email verified','openid-connect','oidc-usermodel-property-mapper',NULL,'c741985c-d234-4bbf-a63f-193d389df5ef'),
('e0a8af36-f259-43dc-ad8d-a203b983c5bb','family name','openid-connect','oidc-usermodel-attribute-mapper',NULL,'3aaf7e24-fa11-408a-96a8-99ed685e0c3e'),
('ea99d4b9-6cc6-4d81-82fd-7dc4f03643c3','picture','openid-connect','oidc-usermodel-attribute-mapper',NULL,'3aaf7e24-fa11-408a-96a8-99ed685e0c3e'),
('ee8eac5a-cd23-4174-86cc-f1404ae18cef','email','openid-connect','oidc-usermodel-attribute-mapper',NULL,'c741985c-d234-4bbf-a63f-193d389df5ef'),
('f0a6ab7d-32d9-4c47-9025-f583209c19f0','nickname','openid-connect','oidc-usermodel-attribute-mapper',NULL,'3aaf7e24-fa11-408a-96a8-99ed685e0c3e'),
('f389436e-08d5-4d63-9176-fff713f2d884','full name','openid-connect','oidc-full-name-mapper',NULL,'3aaf7e24-fa11-408a-96a8-99ed685e0c3e'),
('fa12297d-0ed0-4cb9-839e-3e016c5c9028','zoneinfo','openid-connect','oidc-usermodel-attribute-mapper',NULL,'3aaf7e24-fa11-408a-96a8-99ed685e0c3e'),
('fafc3a0f-c490-40ec-a7ba-4bbae84d9747','locale','openid-connect','oidc-usermodel-attribute-mapper',NULL,'3aaf7e24-fa11-408a-96a8-99ed685e0c3e');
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
('0721009b-1464-4682-a94d-b36b590101ee','true','access.token.claim'),
('0721009b-1464-4682-a94d-b36b590101ee','resource_access.${client_id}.roles','claim.name'),
('0721009b-1464-4682-a94d-b36b590101ee','true','introspection.token.claim'),
('0721009b-1464-4682-a94d-b36b590101ee','String','jsonType.label'),
('0721009b-1464-4682-a94d-b36b590101ee','true','multivalued'),
('0721009b-1464-4682-a94d-b36b590101ee','foo','user.attribute'),
('1e80f15f-7e9e-4313-8c3f-e2206506cd06','true','access.token.claim'),
('1e80f15f-7e9e-4313-8c3f-e2206506cd06','phone_number','claim.name'),
('1e80f15f-7e9e-4313-8c3f-e2206506cd06','true','id.token.claim'),
('1e80f15f-7e9e-4313-8c3f-e2206506cd06','true','introspection.token.claim'),
('1e80f15f-7e9e-4313-8c3f-e2206506cd06','String','jsonType.label'),
('1e80f15f-7e9e-4313-8c3f-e2206506cd06','phoneNumber','user.attribute'),
('1e80f15f-7e9e-4313-8c3f-e2206506cd06','true','userinfo.token.claim'),
('278ebc2d-6747-4280-8fcf-4ea5e8990780','true','access.token.claim'),
('278ebc2d-6747-4280-8fcf-4ea5e8990780','true','id.token.claim'),
('278ebc2d-6747-4280-8fcf-4ea5e8990780','true','introspection.token.claim'),
('278ebc2d-6747-4280-8fcf-4ea5e8990780','country','user.attribute.country'),
('278ebc2d-6747-4280-8fcf-4ea5e8990780','formatted','user.attribute.formatted'),
('278ebc2d-6747-4280-8fcf-4ea5e8990780','locality','user.attribute.locality'),
('278ebc2d-6747-4280-8fcf-4ea5e8990780','postal_code','user.attribute.postal_code'),
('278ebc2d-6747-4280-8fcf-4ea5e8990780','region','user.attribute.region'),
('278ebc2d-6747-4280-8fcf-4ea5e8990780','street','user.attribute.street'),
('278ebc2d-6747-4280-8fcf-4ea5e8990780','true','userinfo.token.claim'),
('35540e84-29e4-42a2-b8cf-817bad5d1715','true','access.token.claim'),
('35540e84-29e4-42a2-b8cf-817bad5d1715','profile','claim.name'),
('35540e84-29e4-42a2-b8cf-817bad5d1715','true','id.token.claim'),
('35540e84-29e4-42a2-b8cf-817bad5d1715','true','introspection.token.claim'),
('35540e84-29e4-42a2-b8cf-817bad5d1715','String','jsonType.label'),
('35540e84-29e4-42a2-b8cf-817bad5d1715','profile','user.attribute'),
('35540e84-29e4-42a2-b8cf-817bad5d1715','true','userinfo.token.claim'),
('3d536bca-c45b-4f14-bf9f-21be6c0471eb','true','access.token.claim'),
('3d536bca-c45b-4f14-bf9f-21be6c0471eb','birthdate','claim.name'),
('3d536bca-c45b-4f14-bf9f-21be6c0471eb','true','id.token.claim'),
('3d536bca-c45b-4f14-bf9f-21be6c0471eb','true','introspection.token.claim'),
('3d536bca-c45b-4f14-bf9f-21be6c0471eb','String','jsonType.label'),
('3d536bca-c45b-4f14-bf9f-21be6c0471eb','birthdate','user.attribute'),
('3d536bca-c45b-4f14-bf9f-21be6c0471eb','true','userinfo.token.claim'),
('44d17c43-6632-403f-8b23-dae3c8f43c0b','true','access.token.claim'),
('44d17c43-6632-403f-8b23-dae3c8f43c0b','given_name','claim.name'),
('44d17c43-6632-403f-8b23-dae3c8f43c0b','true','id.token.claim'),
('44d17c43-6632-403f-8b23-dae3c8f43c0b','true','introspection.token.claim'),
('44d17c43-6632-403f-8b23-dae3c8f43c0b','String','jsonType.label'),
('44d17c43-6632-403f-8b23-dae3c8f43c0b','firstName','user.attribute'),
('44d17c43-6632-403f-8b23-dae3c8f43c0b','true','userinfo.token.claim'),
('453d8f40-dfb4-4d86-bbd1-1bf9f663970a','true','access.token.claim'),
('453d8f40-dfb4-4d86-bbd1-1bf9f663970a','preferred_username','claim.name'),
('453d8f40-dfb4-4d86-bbd1-1bf9f663970a','true','id.token.claim'),
('453d8f40-dfb4-4d86-bbd1-1bf9f663970a','true','introspection.token.claim'),
('453d8f40-dfb4-4d86-bbd1-1bf9f663970a','String','jsonType.label'),
('453d8f40-dfb4-4d86-bbd1-1bf9f663970a','username','user.attribute'),
('453d8f40-dfb4-4d86-bbd1-1bf9f663970a','true','userinfo.token.claim'),
('6164ddde-86b4-471c-96df-1cc349442a37','true','access.token.claim'),
('6164ddde-86b4-471c-96df-1cc349442a37','true','introspection.token.claim'),
('680cb1dd-e20e-405a-830b-bfced29ef607','true','access.token.claim'),
('680cb1dd-e20e-405a-830b-bfced29ef607','groups','claim.name'),
('680cb1dd-e20e-405a-830b-bfced29ef607','true','id.token.claim'),
('680cb1dd-e20e-405a-830b-bfced29ef607','true','introspection.token.claim'),
('680cb1dd-e20e-405a-830b-bfced29ef607','String','jsonType.label'),
('680cb1dd-e20e-405a-830b-bfced29ef607','true','multivalued'),
('680cb1dd-e20e-405a-830b-bfced29ef607','foo','user.attribute'),
('6daa0bb7-445f-4b91-9145-3a7183a40625','Role','attribute.name'),
('6daa0bb7-445f-4b91-9145-3a7183a40625','Basic','attribute.nameformat'),
('6daa0bb7-445f-4b91-9145-3a7183a40625','false','single'),
('74ab064c-36dd-4e5a-9ac2-7c0350c310e7','true','access.token.claim'),
('74ab064c-36dd-4e5a-9ac2-7c0350c310e7','true','introspection.token.claim'),
('7df0e965-954b-4ddb-b85b-95ddbbab7930','true','access.token.claim'),
('7df0e965-954b-4ddb-b85b-95ddbbab7930','realm_access.roles','claim.name'),
('7df0e965-954b-4ddb-b85b-95ddbbab7930','true','introspection.token.claim'),
('7df0e965-954b-4ddb-b85b-95ddbbab7930','String','jsonType.label'),
('7df0e965-954b-4ddb-b85b-95ddbbab7930','true','multivalued'),
('7df0e965-954b-4ddb-b85b-95ddbbab7930','foo','user.attribute'),
('899ec0e4-f063-4761-9d1d-d878f40693d6','true','access.token.claim'),
('899ec0e4-f063-4761-9d1d-d878f40693d6','phone_number_verified','claim.name'),
('899ec0e4-f063-4761-9d1d-d878f40693d6','true','id.token.claim'),
('899ec0e4-f063-4761-9d1d-d878f40693d6','true','introspection.token.claim'),
('899ec0e4-f063-4761-9d1d-d878f40693d6','boolean','jsonType.label'),
('899ec0e4-f063-4761-9d1d-d878f40693d6','phoneNumberVerified','user.attribute'),
('899ec0e4-f063-4761-9d1d-d878f40693d6','true','userinfo.token.claim'),
('8c85ee08-f1aa-4f15-a06d-a90ccd6a8075','true','access.token.claim'),
('8c85ee08-f1aa-4f15-a06d-a90ccd6a8075','true','id.token.claim'),
('8c85ee08-f1aa-4f15-a06d-a90ccd6a8075','true','introspection.token.claim'),
('92f3a4b3-49d5-4126-9a6f-84ad0626c507','true','access.token.claim'),
('92f3a4b3-49d5-4126-9a6f-84ad0626c507','gender','claim.name'),
('92f3a4b3-49d5-4126-9a6f-84ad0626c507','true','id.token.claim'),
('92f3a4b3-49d5-4126-9a6f-84ad0626c507','true','introspection.token.claim'),
('92f3a4b3-49d5-4126-9a6f-84ad0626c507','String','jsonType.label'),
('92f3a4b3-49d5-4126-9a6f-84ad0626c507','gender','user.attribute'),
('92f3a4b3-49d5-4126-9a6f-84ad0626c507','true','userinfo.token.claim'),
('9881e482-cc6d-4ac2-b23c-7332c50e6b24','true','access.token.claim'),
('9881e482-cc6d-4ac2-b23c-7332c50e6b24','website','claim.name'),
('9881e482-cc6d-4ac2-b23c-7332c50e6b24','true','id.token.claim'),
('9881e482-cc6d-4ac2-b23c-7332c50e6b24','true','introspection.token.claim'),
('9881e482-cc6d-4ac2-b23c-7332c50e6b24','String','jsonType.label'),
('9881e482-cc6d-4ac2-b23c-7332c50e6b24','website','user.attribute'),
('9881e482-cc6d-4ac2-b23c-7332c50e6b24','true','userinfo.token.claim'),
('a10d2de7-172e-4c66-819f-8fc235e119d7','true','access.token.claim'),
('a10d2de7-172e-4c66-819f-8fc235e119d7','updated_at','claim.name'),
('a10d2de7-172e-4c66-819f-8fc235e119d7','true','id.token.claim'),
('a10d2de7-172e-4c66-819f-8fc235e119d7','true','introspection.token.claim'),
('a10d2de7-172e-4c66-819f-8fc235e119d7','long','jsonType.label'),
('a10d2de7-172e-4c66-819f-8fc235e119d7','updatedAt','user.attribute'),
('a10d2de7-172e-4c66-819f-8fc235e119d7','true','userinfo.token.claim'),
('ba066341-a721-4c2f-b510-0489f740e3e0','true','access.token.claim'),
('ba066341-a721-4c2f-b510-0489f740e3e0','locale','claim.name'),
('ba066341-a721-4c2f-b510-0489f740e3e0','true','id.token.claim'),
('ba066341-a721-4c2f-b510-0489f740e3e0','true','introspection.token.claim'),
('ba066341-a721-4c2f-b510-0489f740e3e0','String','jsonType.label'),
('ba066341-a721-4c2f-b510-0489f740e3e0','locale','user.attribute'),
('ba066341-a721-4c2f-b510-0489f740e3e0','true','userinfo.token.claim'),
('be3464d2-a938-4161-a7b6-57ce3cb1fc8c','true','access.token.claim'),
('be3464d2-a938-4161-a7b6-57ce3cb1fc8c','upn','claim.name'),
('be3464d2-a938-4161-a7b6-57ce3cb1fc8c','true','id.token.claim'),
('be3464d2-a938-4161-a7b6-57ce3cb1fc8c','true','introspection.token.claim'),
('be3464d2-a938-4161-a7b6-57ce3cb1fc8c','String','jsonType.label'),
('be3464d2-a938-4161-a7b6-57ce3cb1fc8c','username','user.attribute'),
('be3464d2-a938-4161-a7b6-57ce3cb1fc8c','true','userinfo.token.claim'),
('cf69bc4a-2e6c-499c-8cf0-744f8e13183d','true','access.token.claim'),
('cf69bc4a-2e6c-499c-8cf0-744f8e13183d','middle_name','claim.name'),
('cf69bc4a-2e6c-499c-8cf0-744f8e13183d','true','id.token.claim'),
('cf69bc4a-2e6c-499c-8cf0-744f8e13183d','true','introspection.token.claim'),
('cf69bc4a-2e6c-499c-8cf0-744f8e13183d','String','jsonType.label'),
('cf69bc4a-2e6c-499c-8cf0-744f8e13183d','middleName','user.attribute'),
('cf69bc4a-2e6c-499c-8cf0-744f8e13183d','true','userinfo.token.claim'),
('dd8a28fc-a37b-4364-ad4c-f33fecdc9c46','true','access.token.claim'),
('dd8a28fc-a37b-4364-ad4c-f33fecdc9c46','email_verified','claim.name'),
('dd8a28fc-a37b-4364-ad4c-f33fecdc9c46','true','id.token.claim'),
('dd8a28fc-a37b-4364-ad4c-f33fecdc9c46','true','introspection.token.claim'),
('dd8a28fc-a37b-4364-ad4c-f33fecdc9c46','boolean','jsonType.label'),
('dd8a28fc-a37b-4364-ad4c-f33fecdc9c46','emailVerified','user.attribute'),
('dd8a28fc-a37b-4364-ad4c-f33fecdc9c46','true','userinfo.token.claim'),
('e0a8af36-f259-43dc-ad8d-a203b983c5bb','true','access.token.claim'),
('e0a8af36-f259-43dc-ad8d-a203b983c5bb','family_name','claim.name'),
('e0a8af36-f259-43dc-ad8d-a203b983c5bb','true','id.token.claim'),
('e0a8af36-f259-43dc-ad8d-a203b983c5bb','true','introspection.token.claim'),
('e0a8af36-f259-43dc-ad8d-a203b983c5bb','String','jsonType.label'),
('e0a8af36-f259-43dc-ad8d-a203b983c5bb','lastName','user.attribute'),
('e0a8af36-f259-43dc-ad8d-a203b983c5bb','true','userinfo.token.claim'),
('ea99d4b9-6cc6-4d81-82fd-7dc4f03643c3','true','access.token.claim'),
('ea99d4b9-6cc6-4d81-82fd-7dc4f03643c3','picture','claim.name'),
('ea99d4b9-6cc6-4d81-82fd-7dc4f03643c3','true','id.token.claim'),
('ea99d4b9-6cc6-4d81-82fd-7dc4f03643c3','true','introspection.token.claim'),
('ea99d4b9-6cc6-4d81-82fd-7dc4f03643c3','String','jsonType.label'),
('ea99d4b9-6cc6-4d81-82fd-7dc4f03643c3','picture','user.attribute'),
('ea99d4b9-6cc6-4d81-82fd-7dc4f03643c3','true','userinfo.token.claim'),
('ee8eac5a-cd23-4174-86cc-f1404ae18cef','true','access.token.claim'),
('ee8eac5a-cd23-4174-86cc-f1404ae18cef','email','claim.name'),
('ee8eac5a-cd23-4174-86cc-f1404ae18cef','true','id.token.claim'),
('ee8eac5a-cd23-4174-86cc-f1404ae18cef','true','introspection.token.claim'),
('ee8eac5a-cd23-4174-86cc-f1404ae18cef','String','jsonType.label'),
('ee8eac5a-cd23-4174-86cc-f1404ae18cef','email','user.attribute'),
('ee8eac5a-cd23-4174-86cc-f1404ae18cef','true','userinfo.token.claim'),
('f0a6ab7d-32d9-4c47-9025-f583209c19f0','true','access.token.claim'),
('f0a6ab7d-32d9-4c47-9025-f583209c19f0','nickname','claim.name'),
('f0a6ab7d-32d9-4c47-9025-f583209c19f0','true','id.token.claim'),
('f0a6ab7d-32d9-4c47-9025-f583209c19f0','true','introspection.token.claim'),
('f0a6ab7d-32d9-4c47-9025-f583209c19f0','String','jsonType.label'),
('f0a6ab7d-32d9-4c47-9025-f583209c19f0','nickname','user.attribute'),
('f0a6ab7d-32d9-4c47-9025-f583209c19f0','true','userinfo.token.claim'),
('f389436e-08d5-4d63-9176-fff713f2d884','true','access.token.claim'),
('f389436e-08d5-4d63-9176-fff713f2d884','true','id.token.claim'),
('f389436e-08d5-4d63-9176-fff713f2d884','true','introspection.token.claim'),
('f389436e-08d5-4d63-9176-fff713f2d884','true','userinfo.token.claim'),
('fa12297d-0ed0-4cb9-839e-3e016c5c9028','true','access.token.claim'),
('fa12297d-0ed0-4cb9-839e-3e016c5c9028','zoneinfo','claim.name'),
('fa12297d-0ed0-4cb9-839e-3e016c5c9028','true','id.token.claim'),
('fa12297d-0ed0-4cb9-839e-3e016c5c9028','true','introspection.token.claim'),
('fa12297d-0ed0-4cb9-839e-3e016c5c9028','String','jsonType.label'),
('fa12297d-0ed0-4cb9-839e-3e016c5c9028','zoneinfo','user.attribute'),
('fa12297d-0ed0-4cb9-839e-3e016c5c9028','true','userinfo.token.claim'),
('fafc3a0f-c490-40ec-a7ba-4bbae84d9747','true','access.token.claim'),
('fafc3a0f-c490-40ec-a7ba-4bbae84d9747','locale','claim.name'),
('fafc3a0f-c490-40ec-a7ba-4bbae84d9747','true','id.token.claim'),
('fafc3a0f-c490-40ec-a7ba-4bbae84d9747','true','introspection.token.claim'),
('fafc3a0f-c490-40ec-a7ba-4bbae84d9747','String','jsonType.label'),
('fafc3a0f-c490-40ec-a7ba-4bbae84d9747','locale','user.attribute'),
('fafc3a0f-c490-40ec-a7ba-4bbae84d9747','true','userinfo.token.claim');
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
  `ENABLED` bit(1) NOT NULL DEFAULT b'0',
  `EVENTS_ENABLED` bit(1) NOT NULL DEFAULT b'0',
  `EVENTS_EXPIRATION` bigint(20) DEFAULT NULL,
  `LOGIN_THEME` varchar(255) DEFAULT NULL,
  `NAME` varchar(255) DEFAULT NULL,
  `NOT_BEFORE` int(11) DEFAULT NULL,
  `PASSWORD_POLICY` text DEFAULT NULL,
  `REGISTRATION_ALLOWED` bit(1) NOT NULL DEFAULT b'0',
  `REMEMBER_ME` bit(1) NOT NULL DEFAULT b'0',
  `RESET_PASSWORD_ALLOWED` bit(1) NOT NULL DEFAULT b'0',
  `SOCIAL` bit(1) NOT NULL DEFAULT b'0',
  `SSL_REQUIRED` varchar(255) DEFAULT NULL,
  `SSO_IDLE_TIMEOUT` int(11) DEFAULT NULL,
  `SSO_MAX_LIFESPAN` int(11) DEFAULT NULL,
  `UPDATE_PROFILE_ON_SOC_LOGIN` bit(1) NOT NULL DEFAULT b'0',
  `VERIFY_EMAIL` bit(1) NOT NULL DEFAULT b'0',
  `MASTER_ADMIN_CLIENT` varchar(36) DEFAULT NULL,
  `LOGIN_LIFESPAN` int(11) DEFAULT NULL,
  `INTERNATIONALIZATION_ENABLED` bit(1) NOT NULL DEFAULT b'0',
  `DEFAULT_LOCALE` varchar(255) DEFAULT NULL,
  `REG_EMAIL_AS_USERNAME` bit(1) NOT NULL DEFAULT b'0',
  `ADMIN_EVENTS_ENABLED` bit(1) NOT NULL DEFAULT b'0',
  `ADMIN_EVENTS_DETAILS_ENABLED` bit(1) NOT NULL DEFAULT b'0',
  `EDIT_USERNAME_ALLOWED` bit(1) NOT NULL DEFAULT b'0',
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
  `REVOKE_REFRESH_TOKEN` bit(1) NOT NULL DEFAULT b'0',
  `ACCESS_TOKEN_LIFE_IMPLICIT` int(11) DEFAULT 0,
  `LOGIN_WITH_EMAIL_ALLOWED` bit(1) NOT NULL DEFAULT b'1',
  `DUPLICATE_EMAILS_ALLOWED` bit(1) NOT NULL DEFAULT b'0',
  `DOCKER_AUTH_FLOW` varchar(36) DEFAULT NULL,
  `REFRESH_TOKEN_MAX_REUSE` int(11) DEFAULT 0,
  `ALLOW_USER_MANAGED_ACCESS` bit(1) NOT NULL DEFAULT b'0',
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
('45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',60,300,60,NULL,NULL,NULL,0x01,0x00,0,NULL,'master',0,NULL,0x00,0x00,0x00,0x00,'EXTERNAL',1800,36000,0x00,0x00,'9ff32bcf-a496-40a3-8e9f-97f824fc9079',1800,0x00,NULL,0x00,0x00,0x00,0x00,0,1,30,6,'HmacSHA1','totp','ca1b8688-f0bc-4e98-8542-041d760d8a60','5dc161a6-47e2-4940-9d8f-d9171854fac8','7b6bc93f-8cc8-4ad3-8eab-f67231f26a2f','49326a76-5f9e-4367-8f2a-1a2f37e2975e','e4c3edd1-f0a9-4cd2-b6f3-bba52c027c97',2592000,0x00,900,0x01,0x00,'b0ddd428-c645-4c87-8d26-70069ab02e85',0,0x00,0,0,'6bfa157d-62da-4909-bcda-fba0f87d9d58');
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
('_browser_header.contentSecurityPolicy','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','frame-src \'self\'; frame-ancestors \'self\'; object-src \'none\';'),
('_browser_header.contentSecurityPolicyReportOnly','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',''),
('_browser_header.referrerPolicy','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','no-referrer'),
('_browser_header.strictTransportSecurity','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','max-age=31536000; includeSubDomains'),
('_browser_header.xContentTypeOptions','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','nosniff'),
('_browser_header.xFrameOptions','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','SAMEORIGIN'),
('_browser_header.xRobotsTag','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','none'),
('_browser_header.xXSSProtection','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','1; mode=block'),
('bruteForceProtected','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','false'),
('defaultSignatureAlgorithm','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','RS256'),
('displayName','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','Keycloak'),
('displayNameHtml','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','<div class=\"kc-logo-text\"><span>Keycloak</span></div>'),
('failureFactor','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','30'),
('maxDeltaTimeSeconds','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','43200'),
('maxFailureWaitSeconds','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','900'),
('minimumQuickLoginWaitSeconds','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','60'),
('offlineSessionMaxLifespan','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','5184000'),
('offlineSessionMaxLifespanEnabled','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','false'),
('permanentLockout','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','false'),
('quickLoginCheckMilliSeconds','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','1000'),
('realmReusableOtpCode','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','false'),
('waitIncrementSeconds','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','60');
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
('45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd','jboss-logging');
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
  `INPUT` bit(1) NOT NULL DEFAULT b'0',
  `SECRET` bit(1) NOT NULL DEFAULT b'0',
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
('password','password',0x01,0x01,'45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd');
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
('02684e87-6b88-4dad-88bf-4ff3c5d5f466','/admin/master/console/*'),
('10b1e861-ad0d-4406-89b0-9c9a389c67a6','/realms/master/account/*'),
('880cb227-18b1-4f28-8301-db9eb0b7c6ab','/realms/master/account/*');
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
  `ENABLED` bit(1) NOT NULL DEFAULT b'0',
  `DEFAULT_ACTION` bit(1) NOT NULL DEFAULT b'0',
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
('37b2543b-6dd5-4741-95f0-7dfec0539040','VERIFY_EMAIL','Verify Email','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',0x01,0x00,'VERIFY_EMAIL',50),
('7dbf11fd-5202-4445-b62e-d9fce7b82dfe','webauthn-register','Webauthn Register','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',0x01,0x00,'webauthn-register',70),
('862e17d8-c91b-4d79-b01f-e6ca972a19f3','UPDATE_PROFILE','Update Profile','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',0x01,0x00,'UPDATE_PROFILE',40),
('a6fef864-fc9b-432c-a588-e09bc6818205','delete_account','Delete Account','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',0x00,0x00,'delete_account',60),
('c064cc64-7c82-4a54-9789-8bcd6e0ede6b','UPDATE_PASSWORD','Update Password','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',0x01,0x00,'UPDATE_PASSWORD',30),
('cbba9e1b-ec0a-4aa1-a796-dd3a82c6fb29','webauthn-register-passwordless','Webauthn Register Passwordless','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',0x01,0x00,'webauthn-register-passwordless',80),
('dad6f7e4-e856-440c-831d-4c4f3a5156d8','TERMS_AND_CONDITIONS','Terms and Conditions','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',0x00,0x00,'TERMS_AND_CONDITIONS',20),
('e8496a79-6c1e-40d6-aa11-5ad9fbaf0d2f','update_user_locale','Update User Locale','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',0x01,0x00,'update_user_locale',1000),
('ee2e1847-773e-4f26-954c-ca6d8fa4a2ef','CONFIGURE_TOTP','Configure OTP','45ee10fd-7bd4-4643-b0e1-c627a7fc5ccd',0x01,0x00,'CONFIGURE_TOTP',10);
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
  `ALLOW_RS_REMOTE_MGMT` bit(1) NOT NULL DEFAULT b'0',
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
  `OWNER_MANAGED_ACCESS` bit(1) NOT NULL DEFAULT b'0',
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
('10b1e861-ad0d-4406-89b0-9c9a389c67a6','762209fe-b329-4541-bb23-178aed139700'),
('10b1e861-ad0d-4406-89b0-9c9a389c67a6','80dabcd3-44ba-4d1f-b19d-0447b5312819');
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
  PRIMARY KEY (`ID`),
  KEY `IDX_USER_ATTRIBUTE` (`USER_ID`),
  KEY `IDX_USER_ATTRIBUTE_NAME` (`NAME`,`VALUE`),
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
  `EMAIL_VERIFIED` bit(1) NOT NULL DEFAULT b'0',
  `ENABLED` bit(1) NOT NULL DEFAULT b'0',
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
  `REMEMBER_ME` bit(1) NOT NULL DEFAULT b'0',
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
('02684e87-6b88-4dad-88bf-4ff3c5d5f466','+');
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

-- Dump completed on 2026-11-20  5:31:24
