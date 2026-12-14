-- Common (reference) tables. Stored once, on the coordinator shard only.
-- The application enriches shard-local rows with these names in app code,
-- so no query ever joins across shards.

CREATE TABLE IF NOT EXISTS `Organizations` (
    `OrganizationID` INT NOT NULL,
    `OrgName` VARCHAR(120) NOT NULL,
    `OrgType` VARCHAR(40) NULL,
    `Address` VARCHAR(255) NULL,
    `CreatedAt` DATETIME NULL,
    PRIMARY KEY (`OrganizationID`)
);

CREATE TABLE IF NOT EXISTS `Roles` (
    `RoleID` INT NOT NULL,
    `RoleName` VARCHAR(40) NOT NULL,
    `Description` VARCHAR(255) NULL,
    PRIMARY KEY (`RoleID`)
);
