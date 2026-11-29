DROP DATABASE IF EXISTS cyber_platform;
CREATE DATABASE cyber_platform;
USE cyber_platform;


-- =========================================================
-- 1. ASSET
-- =========================================================

CREATE TABLE Asset (
    asset_id INT AUTO_INCREMENT PRIMARY KEY,
    hostname VARCHAR(100) NOT NULL,
    ip_address VARCHAR(45) NOT NULL UNIQUE,

    asset_type ENUM(
        'Server',
        'Workstation',
        'Router',
        'Firewall',
        'Other'
    ) NOT NULL,

    location VARCHAR(100),

    criticality_level ENUM(
        'Low',
        'Medium',
        'High',
        'Critical'
    ) NOT NULL
);


-- =========================================================
-- 2. VULNERABILITY
-- =========================================================

CREATE TABLE Vulnerability (
    vuln_id INT AUTO_INCREMENT PRIMARY KEY,
    cve_code VARCHAR(20) NOT NULL UNIQUE,
    description TEXT,

    patch_status ENUM(
        'Unpatched',
        'In Progress',
        'Patched'
    ) NOT NULL DEFAULT 'Unpatched',

    cvss_score DECIMAL(3,1) NOT NULL,

    CONSTRAINT chk_cvss
    CHECK (cvss_score BETWEEN 0.0 AND 10.0)
);


-- =========================================================
-- 3. ASSET_VULNERABILITY
-- =========================================================

CREATE TABLE Asset_Vulnerability (
    asset_id INT NOT NULL,
    vuln_id INT NOT NULL,
    discovered_date DATE,

    PRIMARY KEY (asset_id, vuln_id),

    CONSTRAINT fk_asset_vulnerability_asset
    FOREIGN KEY (asset_id)
        REFERENCES Asset(asset_id)
        ON DELETE CASCADE,

    CONSTRAINT fk_asset_vulnerability_vulnerability
    FOREIGN KEY (vuln_id)
        REFERENCES Vulnerability(vuln_id)
        ON DELETE CASCADE
);


-- =========================================================
-- 4. ANALYST / SYSTEM USER
-- =========================================================

CREATE TABLE Analyst (
    analyst_id INT AUTO_INCREMENT PRIMARY KEY,
    full_name VARCHAR(100) NOT NULL,
    email VARCHAR(150) NOT NULL UNIQUE,

    -- Actual password hashing will be handled by the backend.
    password_hash VARCHAR(255) NOT NULL,

    role ENUM(
        'Analyst',
        'Manager',
        'Admin'
    ) NOT NULL
);


-- =========================================================
-- 5. INCIDENT
-- =========================================================

CREATE TABLE Incident (
    incident_id INT AUTO_INCREMENT PRIMARY KEY,
    title VARCHAR(150) NOT NULL,
    description VARCHAR(500),
    detection_time DATETIME NOT NULL,

    severity ENUM(
        'Low',
        'Medium',
        'High',
        'Critical'
    ) NOT NULL,

    status ENUM(
        'Open',
        'In-Progress',
        'Resolved',
        'False-Positive'
    ) NOT NULL DEFAULT 'Open',

    resolved_date DATETIME NULL
);


-- =========================================================
-- 6. INCIDENT_ASSET
-- Many-to-Many between Incident and Asset
-- =========================================================

CREATE TABLE Incident_Asset (
    incident_id INT NOT NULL,
    asset_id INT NOT NULL,

    PRIMARY KEY (incident_id, asset_id),

    CONSTRAINT fk_incident_asset_incident
    FOREIGN KEY (incident_id)
        REFERENCES Incident(incident_id)
        ON DELETE CASCADE,

    CONSTRAINT fk_incident_asset_asset
    FOREIGN KEY (asset_id)
        REFERENCES Asset(asset_id)
        ON DELETE CASCADE
);


-- =========================================================
-- 7. INCIDENT_ASSIGNMENT
-- =========================================================

CREATE TABLE Incident_Assignment (
    incident_id INT NOT NULL,
    analyst_id INT NOT NULL,

    assigned_date DATETIME
        NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    PRIMARY KEY (incident_id, analyst_id),

    CONSTRAINT fk_assignment_incident
    FOREIGN KEY (incident_id)
        REFERENCES Incident(incident_id)
        ON DELETE CASCADE,

    CONSTRAINT fk_assignment_analyst
    FOREIGN KEY (analyst_id)
        REFERENCES Analyst(analyst_id)
        ON DELETE CASCADE
);


-- =========================================================
-- 8. SECURITY_EVENT
-- =========================================================

CREATE TABLE Security_Event (
    event_id INT AUTO_INCREMENT PRIMARY KEY,
    event_type VARCHAR(100) NOT NULL,
    event_time DATETIME NOT NULL,
    source_ip VARCHAR(45),
    details VARCHAR(500),

    asset_id INT NOT NULL,
    incident_id INT NULL,

    CONSTRAINT fk_event_asset
    FOREIGN KEY (asset_id)
        REFERENCES Asset(asset_id)
        ON DELETE CASCADE,

    CONSTRAINT fk_event_incident
    FOREIGN KEY (incident_id)
        REFERENCES Incident(incident_id)
        ON DELETE SET NULL
);


-- =========================================================
-- 9. INCIDENT_STATUS_HISTORY
-- Used to keep a history of incident status changes
-- =========================================================

CREATE TABLE Incident_Status_History (
    history_id INT AUTO_INCREMENT PRIMARY KEY,
    incident_id INT NOT NULL,

    old_status VARCHAR(20),
    new_status VARCHAR(20),

    changed_at DATETIME
        NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT fk_history_incident
    FOREIGN KEY (incident_id)
        REFERENCES Incident(incident_id)
        ON DELETE CASCADE
);


-- =========================================================
-- SAMPLE DATA
-- =========================================================


-- =========================================================
-- 10. ASSET SAMPLE DATA
-- =========================================================

INSERT INTO Asset
(hostname, ip_address, asset_type, location, criticality_level)
VALUES
('web-srv-01', '10.0.1.10', 'Server', 'Data Center A', 'Critical'),
('db-srv-01', '10.0.1.20', 'Server', 'Data Center A', 'Critical'),
('hr-pc-05', '10.0.2.15', 'Workstation', 'HR Floor 2', 'Low'),
('core-rtr-01', '10.0.0.1', 'Router', 'Network Room', 'High'),
('mail-srv-01', '10.0.1.30', 'Server', 'Data Center A', 'High'),
('app-srv-02', '10.0.1.40', 'Server', 'Data Center B', 'Critical'),
('fw-edge-01', '10.0.0.2', 'Firewall', 'Network Room', 'Critical'),
('fin-pc-03', '10.0.2.25', 'Workstation', 'Finance Floor 3', 'Medium'),
('it-pc-07', '10.0.2.35', 'Workstation', 'IT Department', 'Medium'),
('reception-pc-01', '10.0.2.50', 'Workstation', 'Main Lobby', 'Low');


-- =========================================================
-- 11. VULNERABILITY SAMPLE DATA
-- =========================================================

INSERT INTO Vulnerability
(cve_code, description, patch_status, cvss_score)
VALUES
(
    'CVE-2021-44228',
    'Log4Shell remote code execution in Apache Log4j',
    'Unpatched',
    10.0
),
(
    'CVE-2017-0144',
    'SMBv1 remote code execution (EternalBlue)',
    'In Progress',
    8.1
),
(
    'CVE-2014-0160',
    'Heartbleed information disclosure in OpenSSL',
    'Patched',
    7.5
),
(
    'CVE-2026-99999',
    'Linux kernel ipv4 checksum validation issue',
    'Patched',
    9.3
),
(
    'CVE-2026-9999',
    'Inappropriate implementation in ANGLE in Google Chrome',
    'In Progress',
    8.8
),
(
    'CVE-2026-9998',
    'Integer overflow in Skia in Google Chrome',
    'Unpatched',
    8.3
),
(
    'CVE-2026-9997',
    'Use after free in Input in Google Chrome',
    'Unpatched',
    8.3
),
(
    'CVE-2026-9996',
    'Out of bounds read in WebRTC in Google Chrome',
    'Patched',
    6.5
),
(
    'CVE-2026-9995',
    'Use after free in WebXR in Google Chrome',
    'In Progress',
    8.8
),
(
    'CVE-2026-9994',
    'Use after free in Core in Google Chrome',
    'Unpatched',
    8.3
),
(
    'CVE-2026-9993',
    'Use after free in Views in Google Chrome',
    'Unpatched',
    8.3
);


-- =========================================================
-- 12. ASSET_VULNERABILITY SAMPLE DATA
-- =========================================================

INSERT INTO Asset_Vulnerability
(asset_id, vuln_id, discovered_date)

SELECT
    a.asset_id,
    v.vuln_id,
    d.dt

FROM (
    SELECT
        'web-srv-01' AS h,
        'CVE-2021-44228' AS c,
        '2026-10-01' AS dt

    UNION ALL
    SELECT 'web-srv-01', 'CVE-2014-0160', '2026-10-02'

    UNION ALL
    SELECT 'web-srv-01', 'CVE-2026-99999', '2026-10-19'

    UNION ALL
    SELECT 'db-srv-01', 'CVE-2017-0144', '2026-10-05'

    UNION ALL
    SELECT 'db-srv-01', 'CVE-2026-99999', '2026-10-19'

    UNION ALL
    SELECT 'mail-srv-01', 'CVE-2014-0160', '2026-10-07'

    UNION ALL
    SELECT 'core-rtr-01', 'CVE-2014-0160', '2026-10-07'

    UNION ALL
    SELECT 'app-srv-02', 'CVE-2021-44228', '2026-10-08'

    UNION ALL
    SELECT 'hr-pc-05', 'CVE-2017-0144', '2026-10-06'

    UNION ALL
    SELECT 'hr-pc-05', 'CVE-2026-9999', '2026-05-30'

    UNION ALL
    SELECT 'fin-pc-03', 'CVE-2026-9998', '2026-05-30'

    UNION ALL
    SELECT 'fin-pc-03', 'CVE-2026-9996', '2026-07-21'

    UNION ALL
    SELECT 'it-pc-07', 'CVE-2026-9997', '2026-05-30'

    UNION ALL
    SELECT 'it-pc-07', 'CVE-2026-9995', '2026-05-30'

    UNION ALL
    SELECT 'reception-pc-01', 'CVE-2026-9994', '2026-07-21'

    UNION ALL
    SELECT 'reception-pc-01', 'CVE-2026-9993', '2026-07-21'
) d

JOIN Asset a
    ON a.hostname = d.h

JOIN Vulnerability v
    ON v.cve_code = d.c;


-- =========================================================
-- 13. ANALYST SAMPLE DATA
-- =========================================================

-- password_hash values below are placeholders for testing.
-- The backend should generate the real password hashes.

INSERT INTO Analyst
(full_name, email, password_hash, role)
VALUES
(
    'Sara Ahmed',
    'sara.ahmed@example.com',
    'pbkdf2_sha256$1500000$HMCT6MjzFqmlNCEhlvi28L$VO/KPq0wdoZCHFQ1kAnPZM8SGa2K0uaBx/Bq9Ro9OSU=',
    'Analyst'
),
(
    'Lama Ali',
    'lama.ali@example.com',
    'pbkdf2_sha256$1500000$21mEc3n38qYbmmGUZzXcQi$M6HxtnQfnz9OaXvTRIlQdhbJor2WGIzl6p30/4/ockk=',
    'Analyst'
),
(
    'Noura Mohammed',
    'noura.m@example.com',
    'pbkdf2_sha256$1500000$uoTbMFOoprSaM57q30z8Mp$cIGUl3YGD9ItrFz69z55H+sRtcBg1lweR9hDEPA0A2k=',
    'Manager'
),
(
    'Reem Khalid',
    'reem.k@example.com',
    'pbkdf2_sha256$1500000$xMqjbm7V1JKKz7Hf5z8Sep$fvQzf/HQX8yPpFu8yx32gVlgDAr3/AX5U8hj7r2PnlQ=',
    'Analyst'
);


-- =========================================================
-- 14. INCIDENT SAMPLE DATA
-- =========================================================

INSERT INTO Incident
(title, description, detection_time, severity, status)
VALUES
(
    'Malware Detection',
    'Malware activity detected on an employee workstation.',
    '2026-11-01 09:15:00',
    'High',
    'Open'
),
(
    'Unauthorized Login Attempts',
    'Multiple failed login attempts were detected.',
    '2026-11-02 11:30:00',
    'Medium',
    'In-Progress'
),
(
    'Ransomware Alert',
    'Potential ransomware behavior detected on a critical server.',
    '2026-11-03 14:10:00',
    'Critical',
    'Open'
),
(
    'False Positive Network Alert',
    'Network alert investigated and confirmed as false positive.',
    '2026-11-04 16:40:00',
    'Low',
    'False-Positive'
);


-- =========================================================
-- 15. INCIDENT_ASSET SAMPLE DATA
-- =========================================================

INSERT INTO Incident_Asset
(incident_id, asset_id)
VALUES
(1, 3),
(2, 2),
(3, 1),
(3, 6),
(4, 4);


-- =========================================================
-- 16. INCIDENT_ASSIGNMENT SAMPLE DATA
-- =========================================================

INSERT INTO Incident_Assignment
(incident_id, analyst_id)
VALUES
(1, 1),
(2, 2),
(3, 1),
(4, 4);


-- =========================================================
-- 17. SECURITY_EVENT SAMPLE DATA
-- =========================================================

INSERT INTO Security_Event
(event_type, event_time, source_ip, details, asset_id, incident_id)
VALUES
(
    'Malware Alert',
    '2026-11-01 09:10:00',
    '10.0.2.15',
    'Suspicious executable detected.',
    3,
    1
),
(
    'Failed Login',
    '2026-11-02 11:25:00',
    '10.0.1.20',
    'Multiple failed login attempts detected.',
    2,
    2
),
(
    'File Encryption Activity',
    '2026-11-03 14:05:00',
    '10.0.1.10',
    'Unusual file encryption activity detected.',
    1,
    3
),
(
    'Network Alert',
    '2026-11-04 16:30:00',
    '10.0.0.1',
    'Suspicious network activity detected.',
    4,
    4
);


-- =========================================================
-- 18. TRIGGER
-- Record every Incident status change
-- =========================================================

DELIMITER //

CREATE TRIGGER trg_incident_status_change
AFTER UPDATE ON Incident
FOR EACH ROW
BEGIN

    IF OLD.status <> NEW.status THEN

        INSERT INTO Incident_Status_History
        (
            incident_id,
            old_status,
            new_status,
            changed_at
        )

        VALUES
        (
            NEW.incident_id,
            OLD.status,
            NEW.status,
            CURRENT_TIMESTAMP
        );

    END IF;

END //

DELIMITER ;


-- =========================================================
-- ASSET & VULNERABILITY QUERIES
-- =========================================================


-- =========================================================
-- 19. Search Critical Assets
-- =========================================================

SELECT *
FROM Asset
WHERE criticality_level = 'Critical';


-- =========================================================
-- 20. Search Asset by IP Address
-- =========================================================

SELECT *
FROM Asset
WHERE ip_address = '10.0.1.10';


-- =========================================================
-- 21. Search Assets by Type
-- =========================================================

SELECT *
FROM Asset
WHERE asset_type = 'Server';


-- =========================================================
-- 22. Vulnerabilities of a Specific Asset
-- =========================================================

SELECT
    a.hostname,
    v.cve_code,
    v.cvss_score,
    v.patch_status

FROM Asset a

INNER JOIN Asset_Vulnerability av
    ON a.asset_id = av.asset_id

INNER JOIN Vulnerability v
    ON av.vuln_id = v.vuln_id

WHERE a.hostname = 'web-srv-01';


-- =========================================================
-- 23. Assets with Most Critical Vulnerabilities
-- =========================================================

SELECT
    a.hostname,
    COUNT(*) AS critical_vulns

FROM Asset a

INNER JOIN Asset_Vulnerability av
    ON a.asset_id = av.asset_id

INNER JOIN Vulnerability v
    ON av.vuln_id = v.vuln_id

WHERE v.cvss_score >= 9.0

GROUP BY
    a.asset_id,
    a.hostname

ORDER BY
    critical_vulns DESC;


-- =========================================================
-- INCIDENT & ANALYST QUERIES
-- =========================================================


-- =========================================================
-- 24. Display All Analysts
-- =========================================================

SELECT *
FROM Analyst;


-- =========================================================
-- 25. Display All Incidents
-- =========================================================

SELECT *
FROM Incident;


-- =========================================================
-- 26. Display All Security Events
-- =========================================================

SELECT *
FROM Security_Event;


-- =========================================================
-- 27. Assign an Incident to an Analyst
-- =========================================================

INSERT INTO Incident_Assignment
(incident_id, analyst_id)
VALUES
(1, 2);


-- =========================================================
-- 28. Update Incident Status
-- This update also tests the status-history trigger
-- =========================================================

UPDATE Incident
SET status = 'In-Progress'
WHERE incident_id = 1;


-- =========================================================
-- 29. Resolve an Incident
-- =========================================================

UPDATE Incident
SET
    status = 'Resolved',
    resolved_date = CURRENT_TIMESTAMP

WHERE incident_id = 2;


-- =========================================================
-- 30. Incidents with Assigned Analysts
-- =========================================================

SELECT
    i.incident_id,
    i.title,
    i.severity,
    i.status,
    a.full_name AS analyst_name,
    ia.assigned_date

FROM Incident i

INNER JOIN Incident_Assignment ia
    ON i.incident_id = ia.incident_id

INNER JOIN Analyst a
    ON ia.analyst_id = a.analyst_id;


-- =========================================================
-- 31. Open Incidents by Severity
-- =========================================================

SELECT
    severity,
    COUNT(*) AS total_open_incidents

FROM Incident

WHERE status IN ('Open', 'In-Progress')

GROUP BY severity;


-- =========================================================
-- 32. Open Incidents by Severity and Asset Type
-- =========================================================

SELECT
    i.severity,
    a.asset_type,

    COUNT(DISTINCT i.incident_id)
        AS total_open_incidents

FROM Incident i

INNER JOIN Incident_Asset ia
    ON i.incident_id = ia.incident_id

INNER JOIN Asset a
    ON ia.asset_id = a.asset_id

WHERE i.status IN ('Open', 'In-Progress')

GROUP BY
    i.severity,
    a.asset_type

ORDER BY
    total_open_incidents DESC;


-- =========================================================
-- 33. Critical Open Incidents
-- =========================================================

SELECT
    incident_id,
    title,
    detection_time,
    status

FROM Incident

WHERE severity = 'Critical'
AND status IN ('Open', 'In-Progress');


-- =========================================================
-- 34. Number of Incidents per Analyst
-- =========================================================

SELECT
    a.analyst_id,
    a.full_name,
    COUNT(ia.incident_id) AS total_incidents

FROM Analyst a

LEFT JOIN Incident_Assignment ia
    ON a.analyst_id = ia.analyst_id

GROUP BY
    a.analyst_id,
    a.full_name;


-- =========================================================
-- 35. Number of Incidents by Severity
-- =========================================================

SELECT
    severity,
    COUNT(*) AS total_incidents

FROM Incident

GROUP BY severity;


-- =========================================================
-- 36. Number of Incidents by Status
-- =========================================================

SELECT
    status,
    COUNT(*) AS total_incidents

FROM Incident

GROUP BY status;


-- =========================================================
-- 37. Security Events with Incident Details
-- =========================================================

SELECT
    se.event_id,
    se.event_type,
    se.event_time,
    se.source_ip,

    i.incident_id,
    i.title,
    i.severity,
    i.status

FROM Security_Event se

LEFT JOIN Incident i
    ON se.incident_id = i.incident_id;


-- =========================================================
-- 38. Number of Security Events per Incident
-- =========================================================

SELECT
    i.incident_id,
    i.title,

    COUNT(se.event_id) AS total_events

FROM Incident i

LEFT JOIN Security_Event se
    ON i.incident_id = se.incident_id

GROUP BY
    i.incident_id,
    i.title;


-- =========================================================
-- 39. Incident Status History
-- =========================================================

SELECT
    h.history_id,
    h.incident_id,
    i.title,
    h.old_status,
    h.new_status,
    h.changed_at

FROM Incident_Status_History h

INNER JOIN Incident i
    ON h.incident_id = i.incident_id

ORDER BY
    h.changed_at DESC;


-- =========================================================
-- 40. VIEW: Open Incident Summary
-- =========================================================

CREATE VIEW Open_Incidents_Summary AS

SELECT
    severity,
    COUNT(*) AS total_open_incidents

FROM Incident

WHERE status IN ('Open', 'In-Progress')

GROUP BY severity;


-- =========================================================
-- 41. Display View
-- =========================================================

SELECT *
FROM Open_Incidents_Summary;


-- =====================================================================
-- PART 1: Fixes and indexes
-- =====================================================================
-- discovered_date must always have a value
ALTER TABLE Asset_Vulnerability MODIFY discovered_date DATE NOT NULL;

-- CVE codes must look like CVE-YYYY-NNNN
ALTER TABLE Vulnerability
    ADD CONSTRAINT chk_cve_format CHECK (cve_code REGEXP '^CVE-[0-9]{4}-[0-9]{4,}$');

-- Indexes for the searches required by the proposal (type, criticality, score)
CREATE INDEX idx_asset_type        ON Asset (asset_type);
CREATE INDEX idx_asset_criticality ON Asset (criticality_level);
CREATE INDEX idx_vuln_cvss         ON Vulnerability (cvss_score);

-- =====================================================================
-- PART 2: Queries (at least 5 per table, at least 2 aggregates per table)
-- =====================================================================

-- ---------------------------------------------------------------------
-- TABLE: Asset
-- ---------------------------------------------------------------------

-- [Asset-1] Search and filter by type and criticality (IN, ORDER BY)
SELECT asset_id, hostname, ip_address, asset_type, criticality_level
FROM Asset
WHERE asset_type IN ('Server', 'Firewall')
  AND criticality_level IN ('High', 'Critical')
ORDER BY criticality_level DESC, hostname;

-- [Asset-2] Search by IP range (LIKE)
SELECT asset_id, hostname, ip_address, location
FROM Asset
WHERE ip_address LIKE '10.0.1.%'
ORDER BY ip_address;

-- [Asset-3] Number of assets per criticality level (aggregate: COUNT, GROUP BY)
SELECT criticality_level, COUNT(*) AS total_assets
FROM Asset
GROUP BY criticality_level
ORDER BY criticality_level DESC;

-- [Asset-4] Vulnerability summary per asset, including assets with none
--           (aggregates: COUNT, MAX, AVG; two LEFT JOINs)
SELECT a.asset_id, a.hostname,
       COUNT(v.vuln_id)            AS vulnerability_count,
       MAX(v.cvss_score)           AS highest_cvss,
       ROUND(AVG(v.cvss_score), 2) AS average_cvss
FROM Asset a
LEFT JOIN Asset_Vulnerability av ON av.asset_id = a.asset_id
LEFT JOIN Vulnerability v        ON v.vuln_id = av.vuln_id
GROUP BY a.asset_id, a.hostname
ORDER BY vulnerability_count DESC, a.hostname;

-- [Asset-5] Assets with the most critical vulnerabilities (CVSS >= 9.0)
--           (INNER JOIN, COUNT, ORDER BY, LIMIT)
SELECT a.hostname, a.criticality_level, COUNT(*) AS critical_vulnerabilities
FROM Asset a
INNER JOIN Asset_Vulnerability av ON av.asset_id = a.asset_id
INNER JOIN Vulnerability v        ON v.vuln_id = av.vuln_id
WHERE v.cvss_score >= 9.0
GROUP BY a.asset_id, a.hostname, a.criticality_level
ORDER BY critical_vulnerabilities DESC, a.hostname
LIMIT 5;

-- [Asset-6] Assets with no vulnerability recorded (LEFT JOIN ... IS NULL)
SELECT a.asset_id, a.hostname, a.asset_type, a.criticality_level
FROM Asset a
LEFT JOIN Asset_Vulnerability av ON av.asset_id = a.asset_id
WHERE av.vuln_id IS NULL;

-- [Asset-7] Assets with more than one vulnerability (GROUP BY, HAVING)
SELECT a.hostname, COUNT(*) AS vulnerability_count
FROM Asset a
INNER JOIN Asset_Vulnerability av ON av.asset_id = a.asset_id
GROUP BY a.asset_id, a.hostname
HAVING COUNT(*) > 1
ORDER BY vulnerability_count DESC, a.hostname;

-- [Asset-8] Locations that hold at least 2 assets (GROUP BY, HAVING)
SELECT location, COUNT(*) AS total_assets
FROM Asset
GROUP BY location
HAVING COUNT(*) >= 2
ORDER BY total_assets DESC, location;

-- ---------------------------------------------------------------------
-- TABLE: Vulnerability
-- ---------------------------------------------------------------------

-- [Vulnerability-1] Critical vulnerabilities not patched yet (WHERE, ORDER BY)
SELECT cve_code, description, cvss_score, patch_status
FROM Vulnerability
WHERE cvss_score >= 9.0 AND patch_status <> 'Patched'
ORDER BY cvss_score DESC, cve_code;

-- [Vulnerability-2] Vulnerabilities per patch status (aggregates: COUNT, AVG, MAX)
SELECT patch_status,
       COUNT(*)                  AS vulnerabilities,
       ROUND(AVG(cvss_score), 2) AS average_cvss,
       MAX(cvss_score)           AS highest_cvss
FROM Vulnerability
GROUP BY patch_status
ORDER BY vulnerabilities DESC;

-- [Vulnerability-3] Severity bands (CASE, GROUP BY, COUNT)
SELECT CASE WHEN cvss_score >= 9.0 THEN 'Critical (9.0-10.0)'
            WHEN cvss_score >= 7.0 THEN 'High (7.0-8.9)'
            WHEN cvss_score >= 4.0 THEN 'Medium (4.0-6.9)'
            ELSE 'Low (0.0-3.9)' END AS severity_band,
       COUNT(*) AS total
FROM Vulnerability
GROUP BY CASE WHEN cvss_score >= 9.0 THEN 'Critical (9.0-10.0)'
              WHEN cvss_score >= 7.0 THEN 'High (7.0-8.9)'
              WHEN cvss_score >= 4.0 THEN 'Medium (4.0-6.9)'
              ELSE 'Low (0.0-3.9)' END
ORDER BY MIN(cvss_score) DESC;

-- [Vulnerability-4] Most widespread vulnerabilities (INNER JOIN, COUNT, ORDER BY, LIMIT)
SELECT v.cve_code, v.patch_status, COUNT(av.asset_id) AS affected_assets
FROM Vulnerability v
INNER JOIN Asset_Vulnerability av ON av.vuln_id = v.vuln_id
GROUP BY v.vuln_id, v.cve_code, v.patch_status
ORDER BY affected_assets DESC, v.cve_code
LIMIT 3;

-- [Vulnerability-5] 2026 CVEs with a score between 8.0 and 9.0 (LIKE, BETWEEN)
SELECT cve_code, cvss_score, patch_status
FROM Vulnerability
WHERE cve_code LIKE 'CVE-2026-%' AND cvss_score BETWEEN 8.0 AND 9.0
ORDER BY cvss_score DESC, cve_code;

-- [Vulnerability-6] Vulnerabilities scoring above the average (subquery with AVG)
SELECT cve_code, cvss_score
FROM Vulnerability
WHERE cvss_score > (SELECT AVG(cvss_score) FROM Vulnerability)
ORDER BY cvss_score DESC, cve_code;

-- [Vulnerability-7] Search by keyword in the description (LIKE)
SELECT cve_code, cvss_score, patch_status
FROM Vulnerability
WHERE description LIKE '%Chrome%' AND description LIKE '%Use after free%'
ORDER BY cve_code;

-- [Vulnerability-8] Vulnerabilities with no linked asset (LEFT JOIN ... IS NULL)
SELECT v.vuln_id, v.cve_code, v.cvss_score
FROM Vulnerability v
LEFT JOIN Asset_Vulnerability av ON av.vuln_id = v.vuln_id
WHERE av.asset_id IS NULL;

-- ---------------------------------------------------------------------
-- TABLE: Asset_Vulnerability
-- ---------------------------------------------------------------------

-- [Asset_Vulnerability-1] Vulnerabilities of one asset, worst first (INNER JOIN x2)
SELECT a.hostname, v.cve_code, v.cvss_score, v.patch_status, av.discovered_date
FROM Asset_Vulnerability av
INNER JOIN Asset a         ON a.asset_id = av.asset_id
INNER JOIN Vulnerability v ON v.vuln_id = av.vuln_id
WHERE a.hostname = 'web-srv-01'
ORDER BY v.cvss_score DESC;

-- [Asset_Vulnerability-2] Count, average and total score per asset (aggregates: COUNT, AVG, SUM)
SELECT a.hostname,
       COUNT(*)                    AS vulnerabilities,
       ROUND(AVG(v.cvss_score), 2) AS average_cvss,
       SUM(v.cvss_score)           AS total_cvss
FROM Asset_Vulnerability av
INNER JOIN Asset a         ON a.asset_id = av.asset_id
INNER JOIN Vulnerability v ON v.vuln_id = av.vuln_id
GROUP BY a.asset_id, a.hostname
ORDER BY total_cvss DESC, a.hostname;

-- [Asset_Vulnerability-3] Vulnerabilities discovered in October 2026 (BETWEEN on DATE)
SELECT av.asset_id, av.vuln_id, av.discovered_date
FROM Asset_Vulnerability av
WHERE av.discovered_date BETWEEN '2026-10-01' AND '2026-10-31'
ORDER BY av.discovered_date, av.asset_id;

-- [Asset_Vulnerability-4] Every asset exposed to EternalBlue (CVE-2017-0144)
SELECT a.hostname, a.ip_address, a.criticality_level, av.discovered_date
FROM Asset_Vulnerability av
INNER JOIN Asset a         ON a.asset_id = av.asset_id
INNER JOIN Vulnerability v ON v.vuln_id = av.vuln_id
WHERE v.cve_code = 'CVE-2017-0144'
ORDER BY a.hostname;

-- [Asset_Vulnerability-5] First and last discovery per vulnerability
--                         (aggregates: MIN, MAX, COUNT DISTINCT)
SELECT v.cve_code,
       MIN(av.discovered_date)     AS first_discovered,
       MAX(av.discovered_date)     AS last_discovered,
       COUNT(DISTINCT av.asset_id) AS assets
FROM Asset_Vulnerability av
INNER JOIN Vulnerability v ON v.vuln_id = av.vuln_id
GROUP BY v.vuln_id, v.cve_code
ORDER BY first_discovered, v.cve_code;

-- [Asset_Vulnerability-6] Unpatched vulnerabilities on Critical assets (3-table join)
SELECT a.hostname, v.cve_code, v.cvss_score, v.patch_status
FROM Asset_Vulnerability av
INNER JOIN Asset a         ON a.asset_id = av.asset_id
INNER JOIN Vulnerability v ON v.vuln_id = av.vuln_id
WHERE a.criticality_level = 'Critical' AND v.patch_status <> 'Patched'
ORDER BY v.cvss_score DESC, a.hostname;

-- [Asset_Vulnerability-7] Number of vulnerabilities per asset, assets without any included (RIGHT JOIN)
SELECT a.hostname, COUNT(av.vuln_id) AS vulnerabilities
FROM Asset_Vulnerability av
RIGHT JOIN Asset a ON a.asset_id = av.asset_id
GROUP BY a.asset_id, a.hostname
ORDER BY vulnerabilities DESC, a.hostname;

-- =====================================================================
-- PART 3: Views
-- =====================================================================
DROP VIEW IF EXISTS v_asset_vulnerability_report;
CREATE VIEW v_asset_vulnerability_report AS
SELECT a.asset_id, a.hostname, a.criticality_level,
       v.cve_code, v.cvss_score, v.patch_status, av.discovered_date
FROM Asset_Vulnerability av
INNER JOIN Asset a         ON a.asset_id = av.asset_id
INNER JOIN Vulnerability v ON v.vuln_id = av.vuln_id;

-- [needs Incident_Asset] (REQ) Critical assets at risk: critical vulnerabilities AND incidents
DROP VIEW IF EXISTS v_critical_assets_at_risk;
CREATE VIEW v_critical_assets_at_risk AS
SELECT a.asset_id, a.hostname, a.criticality_level,
       COALESCE(cv.critical_vulns, 0)  AS critical_vulnerabilities,
       COALESCE(ic.incident_count, 0)  AS incidents
FROM Asset a
LEFT JOIN (SELECT av.asset_id, COUNT(*) AS critical_vulns
           FROM Asset_Vulnerability av
           INNER JOIN Vulnerability v ON v.vuln_id = av.vuln_id
           WHERE v.cvss_score >= 9.0
           GROUP BY av.asset_id) cv ON cv.asset_id = a.asset_id
LEFT JOIN (SELECT asset_id, COUNT(*) AS incident_count
           FROM Incident_Asset
           GROUP BY asset_id) ic ON ic.asset_id = a.asset_id;

-- [Views-1] Read the views
SELECT * FROM v_asset_vulnerability_report WHERE patch_status = 'Unpatched' ORDER BY cvss_score DESC, hostname;
SELECT * FROM v_critical_assets_at_risk
ORDER BY critical_vulnerabilities DESC, incidents DESC, hostname LIMIT 5;

-- =====================================================================
-- PART 4: Triggers and a stored procedure (run in mysql client or Workbench)
-- =====================================================================
DELIMITER $$

-- Trigger 1: a vulnerability cannot be discovered in the future
DROP TRIGGER IF EXISTS trg_av_no_future_date$$
CREATE TRIGGER trg_av_no_future_date
BEFORE INSERT ON Asset_Vulnerability
FOR EACH ROW
BEGIN
    IF NEW.discovered_date > CURRENT_DATE THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'discovered_date cannot be in the future';
    END IF;
END$$

-- Trigger 2: a Critical asset that still has unpatched vulnerabilities cannot be deleted
DROP TRIGGER IF EXISTS trg_asset_block_delete_critical$$
CREATE TRIGGER trg_asset_block_delete_critical
BEFORE DELETE ON Asset
FOR EACH ROW
BEGIN
    IF OLD.criticality_level = 'Critical'
       AND EXISTS (SELECT 1
                   FROM Asset_Vulnerability av
                   INNER JOIN Vulnerability v ON v.vuln_id = av.vuln_id
                   WHERE av.asset_id = OLD.asset_id AND v.patch_status <> 'Patched') THEN
        SIGNAL SQLSTATE '45000'
            SET MESSAGE_TEXT = 'A Critical asset with unpatched vulnerabilities cannot be deleted';
    END IF;
END$$

-- Procedure: search and filter assets by IP prefix, type and criticality
-- (pass NULL to ignore a filter) - the web API can call it directly
DROP PROCEDURE IF EXISTS sp_search_assets$$
CREATE PROCEDURE sp_search_assets(
    IN p_ip   VARCHAR(45),
    IN p_type VARCHAR(20),
    IN p_crit VARCHAR(10)
)
BEGIN
    SELECT asset_id, hostname, ip_address, asset_type, location, criticality_level
    FROM Asset
    WHERE (p_ip   IS NULL OR ip_address LIKE CONCAT(p_ip, '%'))
      AND (p_type IS NULL OR asset_type = p_type)
      AND (p_crit IS NULL OR criticality_level = p_crit)
    ORDER BY criticality_level DESC, hostname;
END$$

DELIMITER ;

-- =====================================================================
-- PART 5: Demo (CRUD inside a transaction that is rolled back)
-- =====================================================================
CALL sp_search_assets('10.0.1.', 'Server', NULL);
CALL sp_search_assets(NULL, NULL, 'Critical');
SET SQL_SAFE_UPDATES = 0; 
START TRANSACTION;
INSERT INTO Asset (hostname, ip_address, asset_type, location, criticality_level)
VALUES ('test-srv-09', '10.0.9.9', 'Server', 'Lab', 'Low');
SET @new_asset = LAST_INSERT_ID();
INSERT INTO Asset_Vulnerability (asset_id, vuln_id, discovered_date)
VALUES (@new_asset, 1, CURRENT_DATE);
UPDATE Vulnerability SET patch_status = 'Patched' WHERE cve_code = 'CVE-2021-44228';
UPDATE Asset SET criticality_level = 'High' WHERE hostname = 'it-pc-07';
DELETE FROM Asset WHERE asset_id = @new_asset;
ROLLBACK;


-- =========================================================
-- CYBERSEC WEBSITE: DEMONSTRATION ACCOUNTS
-- The database team's original SQL above is retained unchanged.
-- These user accounts are added once as part of the SAME import.
-- IDs are generated by MySQL; do not use fixed IDs for new users.
-- Passwords are Django-compatible PBKDF2 hashes, never plaintext.
-- All credentials in README are LOCAL DEMONSTRATION accounts only.
-- =========================================================

INSERT INTO Analyst (full_name, email, password_hash, role) VALUES
('raghd', 'Raghad.su2004@gmail.com', 'pbkdf2_sha256$600000$TmozHAv71HHqlrde5MhRlS$54+IVUqfPYWKjtxteisFppxm3fN19SkS0U2t4Zd/KX4=', 'Analyst'),
('raghd', '4412114@upm.edu.sa', 'pbkdf2_sha256$600000$DNFNsfAZp8BOczjSf43TTP$xE9ZMKNhdgTz5vu3QtKmDntwTofqVw7BKrSkWMIoCFk=', 'Admin'),
('Jody', 'R.su2004@gmail.com', 'pbkdf2_sha256$600000$i0XRVHVIZnTXvUYMWgNv26$NlORnwYXGHsEZ+wAjFh4nfwlvyBr2L2d0sLs/Nt9ixc=', 'Manager'),
('ramy', 'ramy@999.com', 'pbkdf2_sha256$600000$Mj9ameYTZzipQlJFB3UMRL$j0RXoAr2D9tmKwt5XRtxYe5lJrHG+YWhF00S8SeOyOE=', 'Analyst');

-- Verify the ready-made roles after importing.
SELECT analyst_id, full_name, email, role FROM Analyst ORDER BY analyst_id;
