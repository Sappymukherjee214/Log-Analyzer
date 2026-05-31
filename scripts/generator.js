const fs = require('fs');
const path = require('path');

const IP_POOL = [
  '192.168.1.42', '192.168.1.101', '10.0.0.5', '10.0.0.7',
  '172.16.0.4', '172.16.0.21', '8.8.8.8', '1.1.1.1',
  '192.168.1.200', '10.0.0.12'
];

const ATTACKER_IP = '198.51.100.42'; // Simulates SQLi / XSS
const BRUTE_FORCE_IP = '203.0.113.15'; // Simulates failed login brute force
const SCRAPER_IP = '185.190.140.5'; // Simulates high volume traffic scraper

const ENDPOINTS = [
  { path: '/api/users', method: 'GET', weight: 15 },
  { path: '/api/users/:id', method: 'GET', weight: 20 },
  { path: '/api/users', method: 'POST', weight: 5 },
  { path: '/api/login', method: 'POST', weight: 10 },
  { path: '/api/posts', method: 'GET', weight: 15 },
  { path: '/api/posts/:id', method: 'GET', weight: 15 },
  { path: '/api/payment', method: 'POST', weight: 3 },
  { path: '/api/search', method: 'GET', weight: 8 },
  { path: '/index.html', method: 'GET', weight: 5 },
  { path: '/static/js/bundle.js', method: 'GET', weight: 4 },
  { path: '/static/css/main.css', method: 'GET', weight: 3 }
];

const REFERRERS = [
  '"https://google.com/"',
  '"https://github.com/"',
  '"https://news.ycombinator.com/"',
  '"https://twitter.com/"',
  '"-"'
];

const USER_AGENTS = [
  '"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"',
  '"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2.1 Safari/605.1.15"',
  '"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Mobile Safari/537.36"',
  '"curl/8.4.0"',
  '"python-requests/2.31.0"'
];

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

function formatTimestamp(date, formatType) {
  if (formatType === 'iso') {
    return date.toISOString();
  } else if (formatType === 'slash') {
    // 2024/03/15 14:23:01
    const y = date.getFullYear();
    const m = String(date.getMonth() + 1).padStart(2, '0');
    const d = String(date.getDate()).padStart(2, '0');
    const h = String(date.getHours()).padStart(2, '0');
    const min = String(date.getMinutes()).padStart(2, '0');
    const s = String(date.getSeconds()).padStart(2, '0');
    return `${y}/${m}/${d} ${h}:${min}:${s}`;
  } else if (formatType === 'dash-month') {
    // 15-Mar-2024 14:23:01
    const d = String(date.getDate()).padStart(2, '0');
    const m = MONTHS[date.getMonth()];
    const y = date.getFullYear();
    const h = String(date.getHours()).padStart(2, '0');
    const min = String(date.getMinutes()).padStart(2, '0');
    const s = String(date.getSeconds()).padStart(2, '0');
    return `${d}-${m}-${y} ${h}:${min}:${s}`;
  } else if (formatType === 'epoch') {
    // Unix epoch like 1710512581
    return String(Math.floor(date.getTime() / 1000));
  }
  return date.toISOString();
}

function getRandomElement(arr) {
  return arr[Math.floor(Math.random() * arr.length)];
}

function getWeightedEndpoint() {
  const totalWeight = ENDPOINTS.reduce((sum, ep) => sum + ep.weight, 0);
  let r = Math.random() * totalWeight;
  for (const ep of ENDPOINTS) {
    if (r < ep.weight) {
      // Substitute :id with a random number
      let pathStr = ep.path;
      if (pathStr.includes(':id')) {
        pathStr = pathStr.replace(':id', Math.floor(Math.random() * 1000));
      }
      return { path: pathStr, method: ep.method };
    }
    r -= ep.weight;
  }
  return ENDPOINTS[0];
}

function generateResponseTime(path, unitType) {
  let baseMs = 15; // fast standard
  if (path.includes('/payment')) {
    baseMs = 300 + Math.random() * 800; // slow payments
  } else if (path.includes('/users') && Math.random() < 0.05) {
    baseMs = 1200 + Math.random() * 1000; // rare spike
  } else if (path.includes('/search')) {
    baseMs = 80 + Math.random() * 200;
  } else {
    baseMs = 10 + Math.random() * 90;
  }

  const ms = Math.round(baseMs);
  if (unitType === 'seconds') {
    return `${(ms / 1000).toFixed(3)}s`;
  } else if (unitType === 'raw') {
    return String(ms);
  } else {
    return `${ms}ms`;
  }
}

function generateLogLine(date, index, lineCount) {
  const deviationRoll = Math.random();

  // Attack scenario injectors
  // 1. IP brute forcing failed logins
  if (index % 100 === 0 && index < lineCount * 0.4) {
    // 203.0.113.15 hitting /api/login and getting 401s
    const ts = formatTimestamp(date, 'iso');
    const delay = generateResponseTime('/api/login', 'ms');
    return `${ts} ${BRUTE_FORCE_IP} POST /api/login 401 ${delay}`;
  }

  // 2. IP doing heavy scraping
  if (index > lineCount * 0.7 && index < lineCount * 0.9 && Math.random() < 0.6) {
    const ts = formatTimestamp(date, 'iso');
    const ep = getWeightedEndpoint();
    const delay = generateResponseTime(ep.path, 'ms');
    return `${ts} ${SCRAPER_IP} ${ep.method} ${ep.path} 200 ${delay}`;
  }

  // 3. IP running SQL Injection / XSS attacks
  if (index % 450 === 0) {
    const ts = formatTimestamp(date, 'iso');
    const attackType = Math.random();
    let urlPath = '/api/users';
    if (attackType < 0.3) {
      urlPath = '/api/users?id=1%20OR%201=1--';
    } else if (attackType < 0.6) {
      urlPath = '/api/search?q=<script>alert("hack")</script>';
    } else {
      urlPath = '/admin/db_backup.sql';
    }
    const status = urlPath.includes('admin') ? '403' : '200';
    return `${ts} ${ATTACKER_IP} GET ${urlPath} ${status} 12ms`;
  }

  // 4. JSON mixed-in lines (2% rate)
  if (deviationRoll < 0.02) {
    const ep = getWeightedEndpoint();
    const ms = Math.round(15 + Math.random() * 150);
    
    if (Math.random() < 0.5) {
      // JSON format type A (standard)
      return JSON.stringify({
        timestamp: formatTimestamp(date, 'iso'),
        ip: getRandomElement(IP_POOL),
        method: ep.method,
        path: ep.path,
        status: Math.random() < 0.98 ? 200 : 500,
        duration_ms: ms
      });
    } else {
      // JSON format type B (alternative format bolted on)
      return JSON.stringify({
        time: formatTimestamp(date, 'slash'),
        client_ip: getRandomElement(IP_POOL),
        request: {
          method: ep.method,
          uri: ep.path
        },
        response_code: Math.random() < 0.96 ? 200 : 503,
        elapsed_ms: ms
      });
    }
  }

  // 5. Entirely malformed lines (3% rate)
  if (deviationRoll < 0.05) {
    const malformedType = Math.random();
    if (malformedType < 0.3) {
      // Blank or empty whitespace line
      return Math.random() < 0.5 ? '' : '   ';
    } else if (malformedType < 0.6) {
      // Corrupted partial writes
      return `${formatTimestamp(date, 'iso')} ${getRandomElement(IP_POOL)} GET /api/partial-download`;
    } else {
      // Multi-line stack trace representation
      const timestamp = formatTimestamp(date, 'iso');
      return `${timestamp} [ERROR] Database Connection Failed!\nError: Connection timed out after 5000ms\n    at Pool.connect (${path.join('node_modules', 'db', 'pool.js')}:54:12)\n    at async QueryRunner.run (${path.join('node_modules', 'db', 'runner.js')}:102:4)\n    at async /api/users handler (${path.join('src', 'routes', 'users.js')}:24:9)`;
    }
  }

  // 6. Normal line, potentially containing timestamp/unit variations or missing fields (5% rate)
  const tsFormat = deviationRoll < 0.06 ? 'slash' : (deviationRoll < 0.08 ? 'dash-month' : (deviationRoll < 0.10 ? 'epoch' : 'iso'));
  const unitFormat = deviationRoll < 0.12 ? 'seconds' : (deviationRoll < 0.14 ? 'raw' : 'ms');
  
  let statusStr = '200';
  if (deviationRoll < 0.16) {
    statusStr = '-'; // missing status indicator
  } else if (deviationRoll < 0.18) {
    statusStr = ''; // status column entirely skipped
  } else {
    // Normal distribution of status codes
    const statusRoll = Math.random();
    if (statusRoll < 0.82) statusStr = '200';
    else if (statusRoll < 0.86) statusStr = '304';
    else if (statusRoll < 0.90) statusStr = '404';
    else if (statusRoll < 0.93) statusStr = '400';
    else if (statusRoll < 0.96) statusStr = '401';
    else if (statusRoll < 0.98) statusStr = '403';
    else statusStr = '500';
  }

  const ts = formatTimestamp(date, tsFormat);
  const ip = getRandomElement(IP_POOL);
  const { path: urlPath, method } = getWeightedEndpoint();
  const dur = statusStr ? generateResponseTime(urlPath, unitFormat) : '';
  
  let line = `${ts} ${ip} ${method} ${urlPath}`;
  if (statusStr) {
    line += ` ${statusStr}`;
  }
  if (dur) {
    line += ` ${dur}`;
  }

  // Append extra fields like user agent / referrer sometimes (10% of lines)
  if (deviationRoll > 0.90) {
    const ref = getRandomElement(REFERRERS);
    const ua = getRandomElement(USER_AGENTS);
    line += ` ${ref} ${ua}`;
  }

  // Inject leading/trailing whitespace occasionally
  if (deviationRoll > 0.98) {
    line = '   ' + line + '  ';
  }

  return line;
}

function main() {
  const args = process.argv.slice(2);
  const filename = args[0] || 'test_server.log';
  const lineCount = parseInt(args[1], 10) || 20000;
  
  const targetPath = path.isAbsolute(filename) ? filename : path.join(process.cwd(), filename);
  
  console.log(`Generating synthetic logs in: ${targetPath}`);
  console.log(`Total lines: ${lineCount}`);

  const writeStream = fs.createWriteStream(targetPath, { encoding: 'utf8' });
  
  // Starting timestamp 2 days ago
  let currentTime = new Date(Date.now() - 2 * 24 * 60 * 60 * 1000);
  const timeIncrementMs = Math.round((2 * 24 * 60 * 60 * 1000) / lineCount);

  for (let i = 0; i < lineCount; i++) {
    const line = generateLogLine(currentTime, i, lineCount);
    writeStream.write(line + '\n');
    currentTime = new Date(currentTime.getTime() + timeIncrementMs);
  }

  writeStream.end();
  writeStream.on('finish', () => {
    console.log(`Success! Synthesized ${lineCount} log lines successfully.`);
  });
}

if (require.main === module) {
  main();
}
