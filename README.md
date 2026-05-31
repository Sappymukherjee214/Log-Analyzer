# 🚀 Resilient Log Analyzer & Interactive On-Call Dashboard

A professional, zero-dependency Node.js CLI tool and visual analytics suite built to parse, analyze, and diagnose messy, real-world server logs.

## ✨ Features

- 🧠 **Highly Resilient Parser**: Streaming line-by-line parsing that gracefully isolates stack traces, handles malformed lines, parses standard plain text formats, and detects bolted-on JSON logs without ever crashing or dropping data.
- 🕒 **Multi-Format Timestamps**: Resolves and normalizes ISO-8601, Slashed, Dash-Month, and Unix Epoch timestamps to standard ISO strings.
- ⚡ **Adaptive Latency Normalization**: Normalizes response times across units (`ms`, `s`, and raw numbers) to milliseconds for accurate calculations.
- 🔍 **Incident Detection & Alerts**: Highlights high average latencies, 5xx server error spikes, and excessive rate-limiting (429).
- 🛡️ **Security Audit Engine**: Detects potential security threats like Brute Force, Scraper Activity, SQL Injection, and Cross-Site Scripting (XSS) fuzzer runs.
- 📊 **Premium Visual Dashboard**: Automatically compiles a beautiful, responsive, glassmorphic dark-theme HTML report (`report.html`) complete with statistical filters, search functionality, sorting, and inline malformed log inspection.

---

## 🛠️ Installation & Getting Started

This project is built using pure **Node.js** and **Vanilla Web Tech** (HTML/JS/CSS), meaning it has **zero external dependencies**. No `npm install` is required!

### Prerequisites

- Node.js (v14.0.0 or higher recommended)

---

## 📖 How to Run

### 1. Generate Synthetic Log Data

Since server logs can contain sensitive information, we provide a synthetic generator that creates realistic, messy log files containing all the required structural anomalies (stack traces, alternate dates, unit issues, and malformed writes).

Run the generator to create a 20,000-line test log:

```bash
node scripts/generator.js test_server.log 20000
```

### 2. Analyze the Logs

Run the analyzer against any log file (including your own!):

```bash
node src/cli.js test_server.log
```

This will:

1. Parse the entire log file using a memory-safe stream.
2. Output a summary console table with key system statistics directly in your terminal.
3. Compile and write a comprehensive visual report to `report.html` in the current directory.
4. Auto-open `report.html` in your default browser.
