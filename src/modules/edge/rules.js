/**
 * Managed rule set for the edge.
 *
 * The IDs and names follow the CRS convention, because every commercial WAF
 * ships a ruleset that looks like this and operators read the ID, not the text.
 * The patterns are deliberately narrow: a managed rule set is a list of things
 * someone once saw in production, not a proof.
 */

export const RULESET = {
  name: 'FEDNET Managed Rules',
  version: 'CRS 3.3',
  release: 'fed-2026.11',
  paranoia: 1
}

export const MANAGED_RULES = [
  {
    key: 'CRS-942100',
    name: 'SQL injection attack detected',
    category: 'SQLi',
    severity: 'critical',
    action: 'block',
    test: (text) => /(union[\s/*+]+select|or\s+['"]?\w+['"]?\s*=\s*['"]?\w+|sleep\s*\(|benchmark\s*\(|information_schema|into\s+outfile|\bdrop\s+table\b)/i.test(text)
  },
  {
    key: 'CRS-941100',
    name: 'Cross-site scripting attack detected',
    category: 'XSS',
    severity: 'high',
    action: 'block',
    test: (text) => /(<script|onerror\s*=|onload\s*=|javascript\s*:|<svg|document\.cookie|alert\s*\()/i.test(text)
  },
  {
    key: 'CRS-930100',
    name: 'Path traversal attack detected',
    category: 'Traversal',
    severity: 'critical',
    action: 'block',
    test: (text) => /(\.\.[/\\]|%2e%2e|\/etc\/passwd|\/etc\/shadow|win\.ini|boot\.ini)/i.test(text)
  },
  {
    key: 'CRS-932100',
    name: 'Remote command execution attack detected',
    category: 'RCE',
    severity: 'critical',
    action: 'block',
    test: (text) => /(;\s*(cat|ls|id|whoami|uname|curl|wget|bash|sh)\b|\$\(|`[^`]{2,}`|\|\s*(cat|ls|id|whoami)\b)/i.test(text)
  },
  {
    key: 'CRS-913100',
    name: 'Security scanner user agent detected',
    category: 'Scanner',
    severity: 'medium',
    action: 'block',
    test: (text, req) => /(sqlmap|nikto|nmap|masscan|nuclei|ffuf|gobuster|dirbuster|wpscan|acunetix|nessus|openvas|burp)/i.test(String(req.headers['user-agent'] ?? ''))
  },
  {
    key: 'CRS-920300',
    name: 'Request missing a user agent header',
    category: 'Protocol',
    severity: 'low',
    action: 'log',
    test: (text, req) => !req.headers['user-agent']
  },
  {
    key: 'CRS-911100',
    name: 'Automation client detected',
    category: 'Bot',
    severity: 'low',
    action: 'log',
    test: (text, req) => /(curl|wget|python-requests|python-urllib|go-http-client|node-fetch|axios|httpie)/i.test(String(req.headers['user-agent'] ?? ''))
  },
  {
    key: 'CRS-921110',
    name: 'HTTP request smuggling attempt',
    category: 'Protocol',
    severity: 'high',
    action: 'block',
    test: (text, req) => {
      const cl = req.headers['content-length']
      const te = req.headers['transfer-encoding']
      return Boolean(cl && te)
    }
  }
]

/** Rate limiting is a rule too, it just has its own counter. */
export const RATE_RULE = {
  key: 'CRS-901100',
  name: 'Rate limit exceeded',
  category: 'RateLimit',
  severity: 'medium',
  action: 'block'
}

export const CATEGORIES = ['SQLi', 'XSS', 'Traversal', 'RCE', 'Scanner', 'Protocol', 'Bot', 'RateLimit', 'Custom']

export const SEVERITIES = ['low', 'medium', 'high', 'critical']
