// Regular expression to identify UUIDs in URL paths
const UUID_REGEX = /[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/g;
// Regular expression to identify numeric IDs in URL paths
const NUMERIC_ID_REGEX = /\/\d+(?=\/|$)/g;

/**
 * Normalizes parameterized paths so that endpoints like /api/users/12 and /api/users/432
 * are grouped under a single endpoint name `/api/users/:id`.
 */
function normalizePath(rawPath) {
  if (!rawPath) return '/';
  
  // Split path from query string if it exists
  const pathPart = rawPath.split('?')[0];

  let normalized = pathPart
    .replace(UUID_REGEX, ':id')
    .replace(NUMERIC_ID_REGEX, '/:id');

  // Ensure trailing slashes are removed unless it is root
  if (normalized.length > 1 && normalized.endsWith('/')) {
    normalized = normalized.slice(0, -1);
  }

  return normalized;
}

/**
 * Computes statistical percentiles from an array of latencies.
 * Assumes the array is sorted.
 */
function getPercentiles(sortedDurations) {
  const len = sortedDurations.length;
  if (len === 0) {
    return { average: 0, p50: 0, p95: 0, p99: 0 };
  }

  const sum = sortedDurations.reduce((acc, val) => acc + val, 0);
  const average = Math.round(sum / len);

  const p50 = sortedDurations[Math.floor(len * 0.5)];
  const p95 = sortedDurations[Math.floor(len * 0.95)];
  const p99 = sortedDurations[Math.floor(len * 0.99)];

  return { average, p50, p95, p99 };
}

/**
 * Scans a path for security threats such as SQL injection, XSS, and unauthorized admin probing.
 */
function checkSecurityThreats(rawPath) {
  if (!rawPath) return null;

  const pathUpper = decodeURIComponent(rawPath).toUpperCase();

  // SQL Injection signatures
  if (
    pathUpper.includes('UNION') ||
    pathUpper.includes('SELECT') ||
    pathUpper.includes('OR 1=1') ||
    pathUpper.includes("'OR'") ||
    pathUpper.includes('INFORMATION_SCHEMA')
  ) {
    return 'SQL Injection Attempt';
  }

  // Cross-Site Scripting (XSS) signatures
  if (
    pathUpper.includes('<SCRIPT>') ||
    pathUpper.includes('ALERT(') ||
    pathUpper.includes('ONERROR=') ||
    pathUpper.includes('JAVASCRIPT:')
  ) {
    return 'Cross-Site Scripting (XSS) Attempt';
  }

  // Unauthorized Admin / System Probing
  if (
    pathUpper.includes('/ADMIN') ||
    pathUpper.includes('.SQL') ||
    pathUpper.includes('.ENV') ||
    pathUpper.includes('.GIT') ||
    pathUpper.includes('WP-ADMIN') ||
    pathUpper.includes('/ETC/PASSWD')
  ) {
    return 'Unauthorized Administration Probe';
  }

  return null;
}

/**
 * Core log analyzer that aggregates statistical performance and performs security auditing.
 */
function analyzeLogEntries(parserResults) {
  const { validEntries, malformedCount, totalLines } = parserResults;
  const parseRate = totalLines > 0 ? ((validEntries.length / totalLines) * 100).toFixed(2) : '100.00';

  // Endpoint aggregation map
  // Key: "METHOD /normalized/path"
  const endpointMap = {};
  
  // Security audit structures
  const ipMap = {};
  let totalDataTransferBytes = 0; // Simulated data transfer or tracked UA logs
  let totalRequests = validEntries.length;
  let errorCount = 0; // Status >= 500

  // 1. Single pass through all parsed entries
  for (const entry of validEntries) {
    const { ip, method, path: rawPath, status, duration } = entry;
    const normPath = normalizePath(rawPath);
    const endpointKey = `${method} ${normPath}`;

    // Tracks overall 5xx server errors
    const isError = status && status >= 500;
    if (isError) {
      errorCount++;
    }

    // A. Endpoint performance grouping
    if (!endpointMap[endpointKey]) {
      endpointMap[endpointKey] = {
        method,
        path: normPath,
        count: 0,
        errors: 0,
        durations: [],
        statusCodes: {}
      };
    }
    
    const epObj = endpointMap[endpointKey];
    epObj.count++;
    if (isError) {
      epObj.errors++;
    }
    if (duration !== null) {
      epObj.durations.push(duration);
    }
    if (status !== null) {
      epObj.statusCodes[status] = (epObj.statusCodes[status] || 0) + 1;
    } else {
      epObj.statusCodes['MISSING'] = (epObj.statusCodes['MISSING'] || 0) + 1;
    }

    // B. IP security profiling
    if (!ipMap[ip]) {
      ipMap[ip] = {
        ip,
        requests: 0,
        failedLogins: 0, // 401/403
        errorsTriggered: 0, // 5xx
        securityViolations: [],
        suspiciousPaths: []
      };
    }

    const ipObj = ipMap[ip];
    ipObj.requests++;

    if (status === 401 || status === 403) {
      ipObj.failedLogins++;
    }
    if (isError) {
      ipObj.errorsTriggered++;
    }

    // Scan for path-level security violations
    const threatType = checkSecurityThreats(rawPath);
    if (threatType) {
      ipObj.securityViolations.push({
        threatType,
        path: rawPath,
        lineNum: entry.lineNum,
        timestamp: entry.timestamp
      });
      if (!ipObj.suspiciousPaths.includes(rawPath)) {
        ipObj.suspiciousPaths.push(rawPath);
      }
    }
  }

  // 2. Finalize endpoint statistical percentiles
  const endpoints = Object.values(endpointMap).map(ep => {
    // Sort durations to calculate percentiles accurately
    const sorted = [...ep.durations].sort((a, b) => a - b);
    const percentiles = getPercentiles(sorted);
    
    return {
      method: ep.method,
      path: ep.path,
      count: ep.count,
      errorRate: ep.count > 0 ? parseFloat(((ep.errors / ep.count) * 100).toFixed(2)) : 0,
      statusCodes: ep.statusCodes,
      ...percentiles
    };
  }).sort((a, b) => b.count - a.count); // sort by traffic volume

  // 3. Compile Security Threats & Alerts
  const securityThreats = [];
  
  for (const ipVal of Object.values(ipMap)) {
    const threats = [];

    // Brute force warning
    if (ipVal.failedLogins >= 5) {
      threats.push({
        type: 'Brute Force Attempt',
        severity: 'HIGH',
        description: `IP triggered ${ipVal.failedLogins} failed authentication responses (401/403). Potential brute force attack.`
      });
    }

    // High request scraper warning (DDoS / Scraper check)
    const ipTrafficPct = totalRequests > 0 ? (ipVal.requests / totalRequests) * 100 : 0;
    if (ipVal.requests > 100 && ipTrafficPct > 15) {
      threats.push({
        type: 'Scraper / Aggressive Traffic',
        severity: 'MEDIUM',
        description: `IP generated ${ipVal.requests} requests (${ipTrafficPct.toFixed(1)}% of total system traffic).`
      });
    }

    // Vulnerability Exploitations (SQLi/XSS)
    if (ipVal.securityViolations.length > 0) {
      const distinctThreats = [...new Set(ipVal.securityViolations.map(v => v.threatType))].join(', ');
      threats.push({
        type: 'Web Attack / Vulnerability Probing',
        severity: 'CRITICAL',
        description: `IP triggered active injection filters. Detected: ${distinctThreats}. Path count: ${ipVal.suspiciousPaths.length}.`
      });
    }

    if (threats.length > 0) {
      securityThreats.push({
        ip: ipVal.ip,
        requestsCount: ipVal.requests,
        failedLogins: ipVal.failedLogins,
        violations: ipVal.securityViolations,
        threats
      });
    }
  }

  // 4. Incident Response System Alerts & Warnings
  const systemAlerts = [];

  // A. Anomaly Rate Check
  const anomalyPct = totalLines > 0 ? (malformedCount / totalLines) * 100 : 0;
  if (anomalyPct > 5.0) {
    systemAlerts.push({
      title: 'High Log Anomaly Rate',
      severity: 'WARNING',
      metric: `${anomalyPct.toFixed(2)}%`,
      description: 'The number of unparseable log lines, blank lines, or stack traces is unusually high. This could indicate a severe logging misconfiguration or malicious fuzzer traffic.'
    });
  }

  // B. Latency Check
  const allDurations = validEntries.map(e => e.duration).filter(d => d !== null).sort((a, b) => a - b);
  const sysPercentiles = getPercentiles(allDurations);
  
  if (sysPercentiles.average > 300) {
    systemAlerts.push({
      title: 'Degraded Global Latency',
      severity: 'CRITICAL',
      metric: `${sysPercentiles.average}ms avg`,
      description: 'The overall system average response time is above the 300ms SLA threshold. Core services may be experiencing exhaustion.'
    });
  }

  // C. Error Rate Check
  const errorPct = totalRequests > 0 ? (errorCount / totalRequests) * 100 : 0;
  if (errorPct > 2.0) {
    systemAlerts.push({
      title: 'High Server Error Rate',
      severity: 'CRITICAL',
      metric: `${errorPct.toFixed(2)}% 5xx`,
      description: `Active server 5xx error rate (${errorPct.toFixed(2)}%) is above the acceptable 2% threshold. Immediate diagnostics required.`
    });
  }

  // D. SQLi / XSS Attack Alert
  const totalViolations = Object.values(ipMap).reduce((sum, ip) => sum + ip.securityViolations.length, 0);
  if (totalViolations > 0) {
    systemAlerts.push({
      title: 'Active Cyber Exploitations',
      severity: 'HIGH',
      metric: `${totalViolations} blocks`,
      description: `Detected ${totalViolations} web application exploit payloads (SQL Injection, XSS, or unauthorized configuration directory scanning).`
    });
  }

  return {
    totalLines,
    validRequestsCount: totalRequests,
    malformedCount,
    parseRate,
    globalStats: sysPercentiles,
    errorCount,
    errorRate: totalRequests > 0 ? parseFloat((errorCount / totalRequests * 100).toFixed(2)) : 0,
    endpoints,
    securityThreats: securityThreats.sort((a, b) => {
      // Sort CRITICAL first, then HIGH, then MEDIUM
      const getWeight = (tList) => {
        if (tList.some(t => t.severity === 'CRITICAL')) return 3;
        if (tList.some(t => t.severity === 'HIGH')) return 2;
        return 1;
      };
      return getWeight(b.threats) - getWeight(a.threats);
    }),
    systemAlerts
  };
}

module.exports = {
  normalizePath,
  getPercentiles,
  checkSecurityThreats,
  analyzeLogEntries
};
