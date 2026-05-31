#!/usr/bin/env node

const path = require('path');
const fs = require('fs');
const { exec } = require('child_process');
const { parseLogFile } = require('./parser');
const { analyzeLogEntries } = require('./analyzer');
const { compileHtmlReport } = require('./report-generator');

// ANSI Color escapes
const ESC = '\x1b[';
const RESET = `${ESC}0m`;
const BOLD = `${ESC}1m`;
const DIM = `${ESC}2m`;
const UNDERLINE = `${ESC}4m`;

const RED = `${ESC}31m`;
const GREEN = `${ESC}32m`;
const YELLOW = `${ESC}33m`;
const BLUE = `${ESC}34m`;
const MAGENTA = `${ESC}35m`;
const CYAN = `${ESC}36m`;

const RED_BG = `${ESC}41m`;
const YELLOW_BG = `${ESC}43m`;
const GREEN_BG = `${ESC}42m`;

function showHelp() {
  console.log(`
${BOLD}${CYAN}🚀 LOG ANALYZER & INCIDENT RESPONSER${RESET}
----------------------------------------
Analyze messy production logs and generate a beautiful diagnostic dashboard instantly.

${BOLD}Usage:${RESET}
  node src/cli.js <path-to-log-file> [output-html-report]

${BOLD}Arguments:${RESET}
  ${GREEN}<path-to-log-file>${RESET}     Path to the plain text server log file to analyze. (Required)
  ${GREEN}[output-html-report]${RESET}   Name/path of the generated HTML report. (Default: report.html)

${BOLD}Example:${RESET}
  node src/cli.js test_server.log
`);
}

/**
 * Platform-independent way to open a file in the default system web browser.
 */
function openInBrowser(filePath) {
  const platform = process.platform;
  let command = '';

  if (platform === 'win32') {
    command = `start "" "${filePath}"`;
  } else if (platform === 'darwin') {
    command = `open "${filePath}"`;
  } else {
    command = `xdg-open "${filePath}"`;
  }

  exec(command, (err) => {
    if (err) {
      console.log(`\n${YELLOW}⚠️  Could not automatically launch browser: ${err.message}${RESET}`);
      console.log(`👉 Please open the HTML report manually: ${BOLD}${filePath}${RESET}`);
    } else {
      console.log(`\n${GREEN}🎨 Successfully compiled and opened the visual dashboard in your default browser!${RESET}`);
    }
  });
}

async function main() {
  const args = process.argv.slice(2);
  
  if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
    showHelp();
    process.exit(0);
  }

  const logFilePath = args[0];
  const reportFilename = args[1] || 'report.html';
  
  const absoluteLogPath = path.isAbsolute(logFilePath) ? logFilePath : path.resolve(process.cwd(), logFilePath);

  if (!fs.existsSync(absoluteLogPath)) {
    console.error(`\n${RED}❌ Error: Log file does not exist at path:${RESET} ${absoluteLogPath}`);
    console.error(`   Please check the path and try again.\n`);
    process.exit(1);
  }

  console.log(`\n${BOLD}${CYAN}🔍 Analyzing Server Log File:${RESET} ${absoluteLogPath}`);
  console.log(`${DIM}🔄 Streaming contents into parser engine...${RESET}`);

  const startTime = Date.now();

  try {
    const parserResults = await parseLogFile(absoluteLogPath, (linesParsed) => {
      process.stdout.write(`   Parsed ${linesParsed.toLocaleString()} lines...\r`);
    });

    console.log(`   Parsed all ${parserResults.totalLines.toLocaleString()} lines successfully!`);
    console.log(`${DIM}🧠 Processing statistical SLA computations and security audits...${RESET}\n`);

    const analysis = analyzeLogEntries(parserResults);
    const durationMs = Date.now() - startTime;

    // --- TERMINAL SUMMARY OUTPUT ---
    console.log(`${BOLD}${CYAN}========================================================================${RESET}`);
    console.log(`${BOLD}📊  INCIDENT TRIAGE OVERVIEW${RESET}  ${DIM}(Analyzed in ${durationMs}ms)${RESET}`);
    console.log(`${BOLD}${CYAN}========================================================================${RESET}`);

    // Parse Stats Row
    const parseRateColor = parseFloat(analysis.parseRate) > 95 ? GREEN : (parseFloat(analysis.parseRate) > 85 ? YELLOW : RED);
    console.log(`  ${BOLD}Total Volume Processed:${RESET}  ${analysis.totalLines.toLocaleString()} lines`);
    console.log(`  ${BOLD}Parse Success Rate:${RESET}      ${parseRateColor}${analysis.parseRate}%${RESET} (${analysis.validRequestsCount.toLocaleString()} parsed, ${analysis.malformedCount.toLocaleString()} malformed skipped)`);

    // Error Stats Row
    const errorRateColor = analysis.errorRate < 1.0 ? GREEN : (analysis.errorRate < 3.0 ? YELLOW : RED);
    console.log(`  ${BOLD}HTTP Server Errors:${RESET}      ${errorRateColor}${analysis.errorRate}%${RESET} (${analysis.errorCount} total 5xx responses)`);

    // Latency Percentiles Row
    const avgColor = analysis.globalStats.average < 150 ? GREEN : (analysis.globalStats.average < 400 ? YELLOW : RED);
    console.log(`  ${BOLD}Avg System Latency:${RESET}      ${avgColor}${analysis.globalStats.average}ms${RESET}`);
    console.log(`  ${BOLD}Latency Percentiles:${RESET}     p50: ${GREEN}${analysis.globalStats.p50}ms${RESET}  |  p95: ${YELLOW}${analysis.globalStats.p95}ms${RESET}  |  p99: ${RED}${analysis.globalStats.p99}ms${RESET}`);
    console.log(`${BOLD}${CYAN}========================================================================${RESET}`);

    // System SLA Alerts Card
    if (analysis.systemAlerts.length > 0) {
      console.log(`🚨  ${BOLD}${RED}ACTIVE SLA & PERFORMANCE ALERTS${RESET}`);
      for (const alert of analysis.systemAlerts) {
        const severityBg = alert.severity === 'CRITICAL' ? RED_BG : YELLOW_BG;
        console.log(`  [${severityBg}${BOLD} ${alert.severity} ${RESET}] ${BOLD}${alert.title} (${alert.metric})${RESET}`);
        console.log(`    ${DIM}${alert.description}${RESET}`);
      }
      console.log(`${BOLD}${CYAN}========================================================================${RESET}`);
    }

    // Top 5 Slowest Endpoints Table
    console.log(`🐢  ${BOLD}TOP 5 CALL-VOLUME ENDPOINTS${RESET}`);
    console.log(`  ${UNDERLINE}${DIM}Method   Endpoint Path                     Calls    AvgLat   p95Lat   Err%${RESET}`);
    
    const top5 = analysis.endpoints.slice(0, 5);
    for (const ep of top5) {
      const methodStr = ep.method.padEnd(8);
      const pathStr = ep.path.length > 30 ? ep.path.slice(0, 27) + '...' : ep.path.padEnd(30);
      const callsStr = String(ep.count).padStart(7);
      const avgStr = `${ep.average}ms`.padStart(8);
      const p95Str = `${ep.p95}ms`.padStart(8);
      const errStr = `${ep.errorRate}%`.padStart(7);

      let methodColor = CYAN;
      if (ep.method === 'POST') methodColor = GREEN;
      if (ep.method === 'DELETE') methodColor = RED;

      console.log(`  ${methodColor}${methodStr}${RESET}${pathStr}${callsStr}${avgStr}${p95Str}${errStr}`);
    }
    console.log(`${BOLD}${CYAN}========================================================================${RESET}`);

    // Top Security Threats
    const criticalThreats = analysis.securityThreats.filter(t => t.threats.some(tr => tr.severity === 'CRITICAL' || tr.severity === 'HIGH'));
    if (criticalThreats.length > 0) {
      console.log(`🛡️  ${BOLD}${RED}SUSPICIOUS TRAFFIC PROFILE & CYBER THREATS${RESET}`);
      for (const t of criticalThreats.slice(0, 3)) {
        console.log(`  IP: ${BOLD}${RED}${t.ip}${RESET}  (${t.requestsCount} requests, ${t.violations.length} filter violations)`);
        for (const threat of t.threats) {
          console.log(`    ⚠️  [${threat.severity}] ${threat.description}`);
        }
      }
      if (criticalThreats.length > 3) {
        console.log(`  ${DIM}... and ${criticalThreats.length - 3} other suspicious IPs flagged.${RESET}`);
      }
      console.log(`${BOLD}${CYAN}========================================================================${RESET}`);
    }

    // --- COMPILING REPORT.HTML ---
    console.log(`✍️  Compiling interactive Incident Dashboard...`);
    const compiledPath = compileHtmlReport(analysis, parserResults.malformedSamples, reportFilename);
    console.log(`💾 Saved HTML visual analytics file to: ${BOLD}${compiledPath}${RESET}`);
    
    // Open in browser!
    openInBrowser(compiledPath);

  } catch (err) {
    console.error(`\n${RED}❌ Execution crashed while analyzing logs:${RESET}`);
    console.error(err.stack);
    process.exit(1);
  }
}

if (require.main === module) {
  main();
}
