const fs = require('fs');
const path = require('path');

/**
 * Compiles parsed results into a beautiful, self-contained HTML on-call dashboard.
 * Takes the raw data, template HTML, and output filename.
 */
function compileHtmlReport(analysisResults, malformedSamples, outputFilename = 'report.html') {
  const templatePath = path.join(__dirname, 'report-template.html');
  
  if (!fs.existsSync(templatePath)) {
    throw new Error(`Report template not found at: ${templatePath}`);
  }

  let templateContent = fs.readFileSync(templatePath, 'utf8');

  // Stringify structures safely to embed as javascript payloads
  const analysisPayload = JSON.stringify(analysisResults);
  const anomalyPayload = JSON.stringify(malformedSamples);

  // Replace placeholders inside the script tags of template
  templateContent = templateContent
    .replace('null; // __ANALYSIS_DATA__', analysisPayload)
    .replace('null; // __ANOMALY_DATA__', anomalyPayload);

  const outputPath = path.isAbsolute(outputFilename)
    ? outputFilename
    : path.join(process.cwd(), outputFilename);

  fs.writeFileSync(outputPath, templateContent, 'utf8');
  return outputPath;
}

module.exports = {
  compileHtmlReport
};
