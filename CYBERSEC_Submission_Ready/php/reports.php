<?php
// PHP returns summary data used on the Django Reports page.
header('Content-Type: application/json; charset=utf-8');
$configFile = __DIR__ . '/config.local.php';
if (!is_file($configFile)) {
    http_response_code(503);
    echo json_encode(['error' => 'PHP configuration is missing']);
    exit;
}
$config = require $configFile;
$key = $_SERVER['HTTP_X_CYBERSEC_KEY'] ?? '';
if (!$key || !hash_equals($config['report_key'], $key)) {
    http_response_code(403);
    echo json_encode(['error' => 'Not authorized']);
    exit;
}
try {
    $db = new PDO(
        'mysql:host=' . $config['db_host'] . ';dbname=' . $config['db_name'] . ';charset=utf8mb4',
        $config['db_user'], $config['db_password'],
        [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
         PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]
    );
    $summary = [
        'assets' => (int)$db->query('SELECT COUNT(*) FROM Asset')->fetchColumn(),
        'vulnerabilities' => (int)$db->query('SELECT COUNT(*) FROM Vulnerability')->fetchColumn(),
        'open_incidents' => (int)$db->query("SELECT COUNT(*) FROM Incident WHERE status IN ('Open', 'In-Progress')")->fetchColumn()
    ];
    $bySeverity = $db->query('SELECT severity, total_open_incidents FROM Open_Incidents_Summary ORDER BY severity')->fetchAll();
    // Proposal: unresolved incidents grouped by affected asset type.
    $byAssetType = $db->query("SELECT a.asset_type,
        COUNT(DISTINCT i.incident_id) AS total_open_incidents
        FROM Incident i
        INNER JOIN Incident_Asset ia ON ia.incident_id = i.incident_id
        INNER JOIN Asset a ON a.asset_id = ia.asset_id
        WHERE i.status IN ('Open','In-Progress')
        GROUP BY a.asset_type ORDER BY total_open_incidents DESC, a.asset_type")->fetchAll();
    $atRisk = $db->query('SELECT hostname, criticality_level, critical_vulnerabilities, incidents FROM v_critical_assets_at_risk ORDER BY critical_vulnerabilities DESC, incidents DESC LIMIT 10')->fetchAll();
    echo json_encode(['summary' => $summary, 'by_severity' => $bySeverity, 'by_asset_type' => $byAssetType, 'at_risk' => $atRisk]);
} catch (PDOException $e) {
    http_response_code(500);
    echo json_encode(['error' => 'Database query failed']);
}
