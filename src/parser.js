const fs = require('fs');
const readline = require('readline');

// Matches basic IPv4 address
const IP_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$/;

// Months mapping for textual dates
const MONTHS_MAP = {
  jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5,
  jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11
};

/**
 * Normalizes a timestamp string to standard ISO-8601 string in UTC.
 * Returns null if the timestamp is unrecognized or invalid.
 */
function normalizeTimestamp(tsStr) {
  if (!tsStr) return null;
  tsStr = tsStr.trim();

  try {
    // 1. Unix Epoch (10-digit number)
    if (/^\d{10}$/.test(tsStr)) {
      const ms = parseInt(tsStr, 10) * 1000;
      const d = new Date(ms);
      if (!isNaN(d.getTime())) return d.toISOString();
    }

    // 2. ISO 8601 (e.g. 2024-03-15T14:23:01Z)
    if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/i.test(tsStr)) {
      const d = new Date(tsStr);
      if (!isNaN(d.getTime())) return d.toISOString();
    }

    // 3. Slashed Format (e.g. 2024/03/15 14:23:01)
    if (/^\d{4}\/\d{2}\/\d{2}\s\d{2}:\d{2}:\d{2}$/.test(tsStr)) {
      const parts = tsStr.split(/[\/\s:]/);
      const d = new Date(Date.UTC(
        parseInt(parts[0], 10),
        parseInt(parts[1], 10) - 1,
        parseInt(parts[2], 10),
        parseInt(parts[3], 10),
        parseInt(parts[4], 10),
        parseInt(parts[5], 10)
      ));
      if (!isNaN(d.getTime())) return d.toISOString();
    }

    // 4. Dash-Month Format (e.g. 15-Mar-2024 14:23:01)
    const dashMonthMatch = /^(\d{1,2})-([a-zA-Z]{3})-(\d{4})\s(\d{2}):(\d{2}):(\d{2})$/.exec(tsStr);
    if (dashMonthMatch) {
      const day = parseInt(dashMonthMatch[1], 10);
      const monthStr = dashMonthMatch[2].toLowerCase();
      const year = parseInt(dashMonthMatch[3], 10);
      const hour = parseInt(dashMonthMatch[4], 10);
      const min = parseInt(dashMonthMatch[5], 10);
      const sec = parseInt(dashMonthMatch[6], 10);

      const month = MONTHS_MAP[monthStr];
      if (month !== undefined) {
        const d = new Date(Date.UTC(year, month, day, hour, min, sec));
        if (!isNaN(d.getTime())) return d.toISOString();
      }
    }

    // Fallback standard parsing
    const fd = new Date(tsStr);
    if (!isNaN(fd.getTime())) {
      return fd.toISOString();
    }
  } catch (e) {
    // Ignore error, return null below
  }

  return null;
}

/**
 * Normalizes latency/response time string to number of milliseconds.
 * Returns null if missing or invalid.
 */
function normalizeLatency(latStr) {
  if (!latStr) return null;
  latStr = latStr.trim().toLowerCase();

  const match = /^(\d+(?:\.\d+)?)(ms|s)?$/.exec(latStr);
  if (!match) {
    // Try raw number parsing if it's just digits
    const rawVal = parseFloat(latStr);
    return isNaN(rawVal) ? null : rawVal;
  }

  const value = parseFloat(match[1]);
  const unit = match[2];

  if (unit === 's') {
    return Math.round(value * 1000);
  }
  // Default to ms (covers 'ms' or raw values)
  return Math.round(value);
}

/**
 * Smart tokenizer that extracts quotes (to preserve spacing in referrers or User Agents)
 * and splits the remaining parts by whitespace.
 */
function tokenizeLine(line) {
  const quotes = [];
  let placeholderIndex = 0;
  
  // Replace quotes with tokens, e.g. ___QUOTE_PLACEHOLDER_0___
  const processedLine = line.replace(/"([^"]*)"/g, (match, content) => {
    quotes.push(content);
    return `___QUOTE_PLACEHOLDER_${placeholderIndex++}___`;
  });

  // Split by whitespace
  const rawTokens = processedLine.trim().split(/\s+/);
  
  // Restore quoted content in the tokens
  return rawTokens.map(token => {
    return token.replace(/___QUOTE_PLACEHOLDER_(\d+)___/g, (match, idx) => {
      return quotes[parseInt(idx, 10)] || '';
    });
  });
}

/**
 * Parses a standard plain-text log line.
 * Returns parsed object or throws error detailing failure reason.
 */
function parseStandardLine(line) {
  const tokens = tokenizeLine(line);
  
  if (tokens.length < 4) {
    throw new Error('Line contains too few fields to be a valid log entry');
  }

  // Token 0: Timestamp (might be multiple parts for date layouts with spaces)
  // Let's check if Token 1 starts with IP to see if Timestamp had spaces (e.g. Slashed/Dash-Month dates)
  let timestampToken = tokens[0];
  let ipIndex = 1;

  // Slashed dates and Dash-month dates have spaces (e.g., "2024/03/15 14:23:01")
  // So they will be separated into tokens[0] and tokens[1].
  // If tokens[2] is an IP address, we should combine tokens[0] and tokens[1]!
  if (tokens[1] && !IP_REGEX.test(tokens[1]) && IP_REGEX.test(tokens[2])) {
    timestampToken = `${tokens[0]} ${tokens[1]}`;
    ipIndex = 2;
  }

  const timestamp = normalizeTimestamp(timestampToken);
  if (!timestamp) {
    throw new Error(`Invalid or unrecognized timestamp format: "${timestampToken}"`);
  }

  const ip = tokens[ipIndex];
  if (!ip || !IP_REGEX.test(ip)) {
    throw new Error(`Invalid IP address format: "${ip || ''}"`);
  }

  const method = tokens[ipIndex + 1];
  if (!method || !/^[A-Z]{3,9}$/.test(method)) {
    throw new Error(`Invalid HTTP method: "${method || ''}"`);
  }

  const path = tokens[ipIndex + 2];
  if (!path || !path.startsWith('/')) {
    throw new Error(`Invalid request path: "${path || ''}"`);
  }

  // Optional Status code
  let status = null;
  let duration = null;

  const statusToken = tokens[ipIndex + 3];
  if (statusToken) {
    if (statusToken === '-') {
      status = null; // missing indicator
    } else {
      const statusNum = parseInt(statusToken, 10);
      if (!isNaN(statusNum) && statusNum >= 100 && statusNum < 600) {
        status = statusNum;
      }
    }
  }

  // Optional Duration
  const durationToken = tokens[ipIndex + 4];
  if (durationToken) {
    duration = normalizeLatency(durationToken);
  }

  // Collect any remaining tokens as user agent or referrer extra data
  const extraFields = tokens.slice(ipIndex + 5);
  const referrer = extraFields[0] || null;
  const userAgent = extraFields[1] || null;

  return {
    timestamp,
    ip,
    method,
    path,
    status,
    duration,
    referrer,
    userAgent,
    format: 'standard'
  };
}

/**
 * Parses a JSON log line.
 * Returns parsed object or throws error.
 */
function parseJsonLine(line) {
  let parsed;
  try {
    parsed = JSON.parse(line);
  } catch (e) {
    throw new Error(`Malformed JSON content: ${e.message}`);
  }

  // Extract timestamp
  const rawTime = parsed.timestamp || parsed.time || parsed.timestamp_utc;
  const timestamp = normalizeTimestamp(rawTime);
  if (!timestamp) {
    throw new Error(`JSON entry missing valid timestamp: "${rawTime || ''}"`);
  }

  // Extract IP
  const ip = parsed.ip || parsed.client_ip || (parsed.request && parsed.request.ip);
  if (!ip || !IP_REGEX.test(ip)) {
    throw new Error(`JSON entry missing valid client IP: "${ip || ''}"`);
  }

  // Extract Method and Path
  let method = parsed.method;
  let path = parsed.path || parsed.uri || parsed.url;
  
  if (parsed.request && typeof parsed.request === 'object') {
    method = method || parsed.request.method;
    path = path || parsed.request.uri || parsed.request.path || parsed.request.url;
  }

  if (!method || !/^[A-Z]{3,9}$/.test(method)) {
    throw new Error(`JSON entry missing valid HTTP method: "${method || ''}"`);
  }
  if (!path || !path.startsWith('/')) {
    throw new Error(`JSON entry missing valid URL path: "${path || ''}"`);
  }

  // Extract Status
  let status = null;
  const rawStatus = parsed.status !== undefined ? parsed.status : (parsed.response_code !== undefined ? parsed.response_code : (parsed.response && parsed.response.status));
  if (rawStatus !== undefined && rawStatus !== null && rawStatus !== '-') {
    const statusNum = parseInt(rawStatus, 10);
    if (!isNaN(statusNum) && statusNum >= 100 && statusNum < 600) {
      status = statusNum;
    }
  }

  // Extract Duration
  let duration = null;
  const rawDuration = parsed.duration !== undefined ? parsed.duration : (parsed.duration_ms !== undefined ? parsed.duration_ms : (parsed.elapsed_ms !== undefined ? parsed.elapsed_ms : parsed.responseTime));
  if (rawDuration !== undefined && rawDuration !== null) {
    duration = normalizeLatency(String(rawDuration));
  }

  return {
    timestamp,
    ip,
    method,
    path,
    status,
    duration,
    referrer: parsed.referrer || null,
    userAgent: parsed.user_agent || parsed.userAgent || null,
    format: 'json'
  };
}

/**
 * Streaming parser that reads a log file line-by-line, isolating stack traces
 * and malformed entries gracefully.
 */
function parseLogFile(filePath, onProgress = () => {}) {
  return new Promise((resolve, reject) => {
    if (!fs.existsSync(filePath)) {
      return reject(new Error(`Target log file not found at path: ${filePath}`));
    }

    const fileStream = fs.createReadStream(filePath, { encoding: 'utf8' });
    const rl = readline.createInterface({
      input: fileStream,
      crlfDelay: Infinity
    });

    const results = {
      validEntries: [],
      malformedCount: 0,
      malformedSamples: [], // first 100 samples for the HTML report
      totalLines: 0
    };

    let lineNum = 0;
    
    // Stack trace buffer states
    let stackTraceBuffer = null;
    let stackTraceStartLine = 0;

    function flushStackTraceBuffer() {
      if (stackTraceBuffer) {
        results.malformedCount++;
        if (results.malformedSamples.length < 100) {
          results.malformedSamples.push({
            lineNum: stackTraceStartLine,
            reason: 'Multi-line Stack Trace Line',
            content: stackTraceBuffer.join('\n')
          });
        }
        stackTraceBuffer = null;
      }
    }

    rl.on('line', (line) => {
      lineNum++;
      results.totalLines++;
      
      const trimmed = line.trim();

      // Skip entirely blank/empty lines but count them as anomalies
      if (trimmed === '') {
        flushStackTraceBuffer();
        results.malformedCount++;
        if (results.malformedSamples.length < 100) {
          results.malformedSamples.push({
            lineNum,
            reason: 'Blank/Whitespace Line',
            content: line
          });
        }
        return;
      }

      // Check if this looks like a stack trace continuation line (starts with "at " or indentation + "at ")
      if (/^(?:\s*at\s+[\w\.\$/\(\)-]+|    at |Error: |Exception |^\s+\+ \d+ more)/.test(line)) {
        if (!stackTraceBuffer) {
          stackTraceBuffer = [line];
          stackTraceStartLine = lineNum;
        } else {
          stackTraceBuffer.push(line);
        }
        return;
      }

      // If we got a normal line but there is still an active stack trace buffer, flush it!
      flushStackTraceBuffer();

      // Attempt parsing
      try {
        if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
          // JSON Line
          const parsed = parseJsonLine(trimmed);
          results.validEntries.push({ ...parsed, lineNum });
        } else {
          // Plain Text Line
          const parsed = parseStandardLine(line);
          results.validEntries.push({ ...parsed, lineNum });
        }
      } catch (err) {
        results.malformedCount++;
        if (results.malformedSamples.length < 100) {
          results.malformedSamples.push({
            lineNum,
            reason: err.message,
            content: line
          });
        }
      }

      if (lineNum % 5000 === 0) {
        onProgress(lineNum);
      }
    });

    rl.on('close', () => {
      flushStackTraceBuffer(); // Flush any remaining stack trace buffer
      resolve(results);
    });

    rl.on('error', (err) => {
      reject(err);
    });
  });
}

module.exports = {
  normalizeTimestamp,
  normalizeLatency,
  tokenizeLine,
  parseStandardLine,
  parseJsonLine,
  parseLogFile
};
