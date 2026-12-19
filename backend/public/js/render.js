function node(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}
const severityClass = value => 'severity-' + String(value || '').toLowerCase().replace(/[^a-z]/g, '');
const sentenceCase = value => String(value || '').toLowerCase().replace(/^\p{L}/u, letter => letter.toUpperCase());

function base(target, title, caption) {
  target.replaceChildren();
  const summary = node('div', 'result-summary');
  summary.append(node('h3', 'result-number display', title), node('p', 'result-caption', caption));
  const details = node('div', 'result-details');
  target.append(summary, details);
  target.hidden = false;
  return details;
}
function finding(parent, severity, title, description, evidence, recommendation) {
  const article = node('article', 'finding');
  article.append(node('h4', severityClass(severity), (severity ? severity + ' / ' : '') + title));
  if (description) article.append(node('p', '', description));
  if (evidence) { const line = node('p'); line.append(node('code', '', evidence)); article.append(line); }
  if (recommendation) {
    const disclosure = node('details');
    disclosure.append(node('summary', '', 'Read guidance'), node('p', '', recommendation));
    article.append(disclosure);
  }
  parent.append(article);
}
function recommendations(parent, items) {
  if (!items || !items.length) return;
  const disclosure = node('details', 'finding');
  disclosure.append(node('summary', '', 'Recommendations'));
  const list = node('ul', 'finding-list');
  for (const item of items) list.append(node('li', '', item));
  disclosure.append(list);
  parent.append(disclosure);
}
export function renderError(target, message) {
  const details = base(target, 'Try again.', 'The scan could not complete.');
  const error = node('p', 'form-error', message);
  error.setAttribute('role', 'alert');
  details.append(error);
}
export function renderReport(target, kind, report) {
  if (kind === 'sbom') {
    const details = base(target, report.vulnerability_count + (report.vulnerability_count === 1 ? ' finding.' : ' findings.'), report.format + ' · ' + report.component_count + ' components · ' + report.device_criticality_label);
    finding(details, '', 'Inventory coverage', report.components_with_purls + ' components include package URLs. ' + report.advisory_coverage + '.');
    finding(details, '', 'Priority summary', Object.entries(report.priority_counts).map(([priority, count]) => priority + ': ' + count).join(' · '));
    for (const item of report.findings) {
      const component = item.component.name + '@' + item.component.version;
      const evidence = item.component.purl || ('CVSS ' + (item.cvss_score == null ? 'unrated' : item.cvss_score));
      finding(details, item.priority, item.id + ' · ' + component, item.severity + ' · priority score ' + (item.priority_score == null ? 'unrated' : item.priority_score + '/100') + (item.exploitable ? ' · marked exploitable in the SBOM' : '') + ' · ' + item.description, evidence, item.recommendation);
    }
    if (!report.findings.length) finding(details, '', 'No embedded vulnerability findings', report.advisory_coverage + '. This result does not establish that the listed software is vulnerability-free.');
    if (report.findings_truncated) finding(details, 'Review', 'Display limit reached', 'The report contains more findings than the 500 shown here. Use the JSON CLI output to review the complete result.');
    finding(details, '', 'Triage limits', report.limitations);
    finding(details, '', 'Scoring method', report.scoring_method);
  } else if (kind === 'injection') {
    const total = report.summary.total;
    const details = base(target, String(total).padStart(2, '0') + (total === 1 ? ' finding.' : ' findings.'), 'Recognizable syntax · review in context');
    for (const item of report.findings) finding(details, item.severity, item.attack_type, item.description, item.matched, item.recommendation);
    if (!total) finding(details, '', 'No configured syntax matched', 'This result describes the patterns checked. It does not establish that an application is secure.');
  } else if (kind === 'phishing') {
    const details = base(target, report.risk_score + ' / 100', 'Heuristic score · ' + sentenceCase(report.risk_level));
    for (const item of report.indicators) finding(details, item.risk, item.name, item.description, item.evidence);
    if (!report.indicators.length) finding(details, '', 'No strong signals matched', 'An unfamiliar message or URL can still be malicious.');
    recommendations(details, report.recommendations);
  } else if (kind === 'data') {
    const details = base(target, report.classification + '.', report.sensitive_items.length + ' sensitive pattern matches');
    if (report.scanned_text_preview) {
      details.append(node('p', 'module-number', 'REDACTED PREVIEW'), node('p', 'redacted-preview', report.scanned_text_preview));
    }
    for (const item of report.sensitive_items) finding(details, item.sensitivity, item.data_type, '', item.value_preview, item.recommendation);
    if (!report.sensitive_items.length) finding(details, '', 'No configured identifiers matched', 'This is not clearance to publish. Unrecognized identifiers and names can still be sensitive.');
    recommendations(details, report.recommendations);
  } else {
    const results = report.results;
    const phish = [results.phishing_text, results.phishing_url].filter(Boolean).sort((a, b) => b.risk_score - a.risk_score)[0];
    const count = Number(Boolean(results.injection)) + Number(Boolean(results.data_protection)) + Number(Boolean(phish));
    const details = base(target, count + (count === 1 ? ' engine.' : ' engines.'), 'Full scan · ' + new Date(report.scanned_at).toLocaleTimeString());
    if (results.injection) {
      const summary = results.injection.summary;
      finding(details, summary.critical ? 'Critical' : summary.high ? 'High' : '', 'Injection', summary.total + ' pattern findings. Critical: ' + summary.critical + '. High: ' + summary.high + '.');
    }
    if (phish) finding(details, phish.risk_level, 'Phishing', 'Heuristic score: ' + phish.risk_score + '/100. Text and URL results are considered when supplied.');
    if (results.data_protection) finding(details, results.data_protection.classification === 'Restricted' ? 'Critical' : '', 'Data protection', results.data_protection.classification + ' classification. ' + results.data_protection.sensitive_items.length + ' sensitive pattern matches.');
  }
}
export function renderEvaluation(target, report) {
  target.replaceChildren();
  const wrap = node('div', 'table-wrap'), table = node('table');
  const caption = node('caption', 'sr-only', 'Measurements on the checked-in synthetic regression corpus');
  const head = node('thead'), headers = node('tr');
  for (const text of ['ENGINE', 'CASES', 'PRECISION', 'RECALL', 'FALSE ALARMS']) {
    const cell = node('th', '', text); cell.scope = 'col'; headers.append(cell);
  }
  head.append(headers);
  const body = node('tbody');
  for (const [name, metrics] of Object.entries(report.modules)) {
    const row = node('tr');
    for (const value of [name === 'data' ? 'Data patterns' : sentenceCase(name), metrics.cases, (metrics.precision * 100).toFixed(1) + '%', (metrics.recall * 100).toFixed(1) + '%', metrics.fp]) row.append(node('td', '', String(value)));
    body.append(row);
  }
  table.append(caption, head, body); wrap.append(table); target.append(wrap);
}
