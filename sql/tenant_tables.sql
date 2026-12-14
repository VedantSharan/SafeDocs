-- Tenant tables. Created on EVERY shard; rows live on shard (OrganizationID % SHARD_COUNT).
-- Identifier columns hold shard-scoped IDs: shard_index * 1,000,000,000 + local sequence.

CREATE TABLE IF NOT EXISTS `Users` (
    `UserID` BIGINT NOT NULL,
    `Name` VARCHAR(120) NOT NULL,
    `Email` VARCHAR(160) NOT NULL,
    `ContactNumber` VARCHAR(32) NULL,
    `Age` INT NULL,
    `RoleID` INT NULL,
    `OrganizationID` INT NOT NULL,
    `AccountStatus` VARCHAR(20) NOT NULL DEFAULT 'Active',
    PRIMARY KEY (`UserID`),
    KEY `idx_users_org_role_status` (`OrganizationID`, `RoleID`, `AccountStatus`)
);

CREATE TABLE IF NOT EXISTS `Documents` (
    `DocID` BIGINT NOT NULL,
    `DocName` VARCHAR(255) NOT NULL,
    `DocSize` BIGINT NOT NULL,
    `NumberOfPages` INT NOT NULL,
    `FilePath` VARCHAR(255) NOT NULL,
    `ConfidentialityLevel` VARCHAR(40) NOT NULL,
    `IsPasswordProtected` TINYINT(1) NOT NULL DEFAULT 0,
    `OwnerUserID` BIGINT NOT NULL,
    `OrganizationID` INT NOT NULL,
    `CreatedAt` DATETIME NOT NULL,
    `LastModifiedAt` DATETIME NOT NULL,
    PRIMARY KEY (`DocID`),
    KEY `idx_documents_org_lastmodified` (`OrganizationID`, `LastModifiedAt`),
    KEY `idx_documents_owner_lastmodified` (`OwnerUserID`, `LastModifiedAt`)
);

-- AccessType is cumulative in the application: Delete implies Edit implies View.
CREATE TABLE IF NOT EXISTS `Permissions` (
    `PermissionID` BIGINT NOT NULL,
    `DocID` BIGINT NOT NULL,
    `UserID` BIGINT NOT NULL,
    `AccessType` VARCHAR(10) NOT NULL,
    `GrantedAt` DATETIME NOT NULL,
    PRIMARY KEY (`PermissionID`),
    UNIQUE KEY `uq_permissions_doc_user_access` (`DocID`, `UserID`, `AccessType`),
    KEY `idx_permissions_user_doc_access` (`UserID`, `DocID`, `AccessType`)
);

-- Login credentials for project users (hashed with Werkzeug's scrypt).
CREATE TABLE IF NOT EXISTS `UserPasswords` (
    `id` INT NOT NULL AUTO_INCREMENT,
    `UserID` BIGINT NOT NULL,
    `LoginUsername` VARCHAR(80) NOT NULL,
    `PasswordHash` VARCHAR(255) NOT NULL,
    `IsActive` TINYINT(1) NOT NULL DEFAULT 1,
    `CreatedAt` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `LastModifiedAt` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_userpasswords_userid` (`UserID`),
    UNIQUE KEY `uq_userpasswords_loginusername` (`LoginUsername`)
);

-- Per-document access passwords (hashed). A gate in front of the viewer, not encryption.
CREATE TABLE IF NOT EXISTS `DocPasswords` (
    `id` INT NOT NULL AUTO_INCREMENT,
    `DocID` BIGINT NOT NULL,
    `PasswordHash` VARCHAR(255) NOT NULL,
    `CreatedAt` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `LastModifiedAt` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uq_docpasswords_docid` (`DocID`)
);

-- Part of the original data model; not yet read or written by the web application.
CREATE TABLE IF NOT EXISTS `Logs` (
    `LogID` BIGINT NOT NULL,
    `UserID` BIGINT NOT NULL,
    `DocID` BIGINT NOT NULL,
    `ActionType` VARCHAR(20) NOT NULL,
    `ActionTimestamp` DATETIME NOT NULL,
    `IPAddress` VARCHAR(45) NULL,
    PRIMARY KEY (`LogID`),
    KEY `idx_logs_doc_action_time` (`DocID`, `ActionType`, `ActionTimestamp`),
    KEY `idx_logs_user_time` (`UserID`, `ActionTimestamp`)
);

CREATE TABLE IF NOT EXISTS `Versions` (
    `VersionID` BIGINT NOT NULL,
    `DocID` BIGINT NOT NULL,
    `VersionNumber` INT NOT NULL,
    `ModifiedByUserID` BIGINT NOT NULL,
    `ModifiedAt` DATETIME NOT NULL,
    `ChangeSummary` VARCHAR(255) NULL,
    PRIMARY KEY (`VersionID`),
    KEY `idx_versions_doc` (`DocID`, `VersionNumber`)
);
