/**
 * Managed rule set for the edge.
 *
 * Real WAF rule sets are not eight checks: the OWASP Core Rule Set is about
 * 250 rules grouped by attack class, each with a paranoia level and a severity
 * that converts to an anomaly score. This file follows that shape. The IDs are
 * CRS-style, the groups are the CRS request groups, and the patterns are the
 * kind of thing a ruleset maintainer writes after a bad week.
 *
 * Each rule: [id, group, name, severity, paranoia, scope, pattern]
 *   scope: url | body | ua | headers | method | all
 */

export const RULESET = {
  name: 'FEDNET Managed Rules',
  version: 'CRS 3.3',
  release: 'fed-2026.11',
  paranoia: 1,
  threshold: 5
}

export const RULE_GROUPS = [
  { key: 'REQUEST-911', name: 'Method enforcement', category: 'Protocol' },
  { key: 'REQUEST-913', name: 'Scanner detection', category: 'Scanner' },
  { key: 'REQUEST-920', name: 'Protocol enforcement', category: 'Protocol' },
  { key: 'REQUEST-921', name: 'Protocol attack', category: 'Protocol' },
  { key: 'REQUEST-930', name: 'Local file inclusion', category: 'Traversal' },
  { key: 'REQUEST-931', name: 'Remote file inclusion', category: 'RFI' },
  { key: 'REQUEST-932', name: 'Remote command execution', category: 'RCE' },
  { key: 'REQUEST-933', name: 'PHP injection', category: 'PHP' },
  { key: 'REQUEST-934', name: 'Node.js injection', category: 'RCE' },
  { key: 'REQUEST-941', name: 'Cross-site scripting', category: 'XSS' },
  { key: 'REQUEST-942', name: 'SQL injection', category: 'SQLi' },
  { key: 'REQUEST-943', name: 'Session fixation', category: 'Session' },
  { key: 'REQUEST-944', name: 'Java attack', category: 'Java' },
  { key: 'REQUEST-955', name: 'Web shells', category: 'WebShell' }
]

export const SEVERITY_SCORE = { critical: 5, high: 4, medium: 3, low: 2 }

/* [id, group, name, severity, paranoia, scope, pattern] */
const RULES = [
  // 911 · method enforcement
  ['911100', 'REQUEST-911', 'Request method is not allowed by policy', 'critical', 1, 'method', '^(?:TRACE|TRACK|CONNECT|DEBUG|PROPFIND|PROPPATCH|MKCOL)$'],

  // 913 · scanner detection
  ['913100', 'REQUEST-913', 'Security scanner user agent (sqlmap)', 'critical', 1, 'ua', 'sqlmap'],
  ['913101', 'REQUEST-913', 'Security scanner user agent (nikto)', 'critical', 1, 'ua', 'nikto'],
  ['913102', 'REQUEST-913', 'Network mapper user agent', 'critical', 1, 'ua', '(?:nmap|masscan|zmap|unicornscan)'],
  ['913103', 'REQUEST-913', 'Content discovery tool user agent', 'critical', 1, 'ua', '(?:nuclei|ffuf|gobuster|dirbuster|feroxbuster|wfuzz|dirb|dirsearch)'],
  ['913104', 'REQUEST-913', 'Commercial scanner user agent', 'critical', 1, 'ua', '(?:acunetix|nessus|openvas|qualys|netsparker|burp|owasp[- ]?zap|appscan|w3af|skipfish|arachni|invicti)'],
  ['913110', 'REQUEST-913', 'Scanner specific request header', 'high', 1, 'headers', '(?:x-scanner|acunetix[-_]aspect|nessus[-_]|x-scan|x-ratproxy)'],
  ['913120', 'REQUEST-913', 'Scanner specific cookie', 'high', 1, 'headers', '(?:_acunetix|__scan|acunetix_wvs)'],
  ['913130', 'REQUEST-913', 'Automation client user agent', 'low', 1, 'ua', '(?:curl|wget|python-requests|python-urllib|go-http-client|node-fetch|axios|httpie|libwww-perl)'],
  ['913140', 'REQUEST-913', 'Headless browser user agent', 'low', 2, 'ua', '(?:headlesschrome|phantomjs|selenium|puppeteer|playwright)'],
  ['913150', 'REQUEST-913', 'Request without a user agent', 'low', 1, 'ua', '^$'],

  // 920 · protocol enforcement
  ['920240', 'REQUEST-920', 'Invalid character set in content type', 'medium', 2, 'headers', 'charset\\s*=\\s*[^\\w\\-;,"\\s]{1,20}'],
  ['920270', 'REQUEST-920', 'Null byte in request', 'critical', 1, 'all', '(?:%00|\\\\x00|\\x00)'],
  ['920274', 'REQUEST-920', 'Header injection attempt', 'critical', 1, 'headers', '[\\r\\n]+\\s*(?:content-length|location|set-cookie|host)\\s*:'],
  ['920350', 'REQUEST-920', 'Host header is a numeric address', 'medium', 2, 'headers', '"host"\\s*:\\s*"\\d{1,3}(?:\\.\\d{1,3}){3}'],
  ['920430', 'REQUEST-920', 'Unexpected content type for request body', 'low', 3, 'headers', '"content-type"\\s*:\\s*"(?!application/json|text/plain|application/x-www-form-urlencoded|multipart/form-data)'],
  ['920440', 'REQUEST-920', 'URL file extension is restricted by policy', 'medium', 1, 'url', '\\.(?:bak|old|orig|save|swp|sql|ini|log|conf|env|git|svn|ds_store)(?:\\?|$|/|&)'],
  ['920450', 'REQUEST-920', 'CRLF sequence in request', 'critical', 1, 'all', '(?:%0d%0a|%0a%0d)'],
  ['920460', 'REQUEST-920', 'Abnormal character escaping', 'medium', 3, 'url', '(?:%c0%ae|%c0%af|%e0%80%af)'],
  ['920470', 'REQUEST-920', 'Illegal content type charset', 'low', 3, 'headers', 'charset\\s*=\\s*(?:utf-7|ibm037|ibm500)'],

  // 921 · protocol attack
  ['921110', 'REQUEST-921', 'HTTP request smuggling (content-length and transfer-encoding)', 'critical', 1, 'headers', '"transfer-encoding"[^}]*"content-length"|"content-length"[^}]*"transfer-encoding"'],
  ['921120', 'REQUEST-921', 'HTTP response splitting attack', 'critical', 1, 'all', '%0d%0a(?:content-length|content-type|location|set-cookie)\\s*:'],
  ['921130', 'REQUEST-921', 'Encoded newline in request', 'medium', 2, 'url', '%0d%0a'],
  ['921140', 'REQUEST-921', 'HTTP header injection via newline', 'critical', 1, 'headers', '\\n\\s*(?:content-length|location|set-cookie)\\s*:'],
  ['921150', 'REQUEST-921', 'HTTP header injection in request line', 'medium', 2, 'url', '(?:%0d|%0a)'],
  ['921160', 'REQUEST-921', 'Multiple content-length headers', 'critical', 2, 'headers', '"content-length"[^}]*"content-length"'],
  ['921170', 'REQUEST-921', 'Multiple host headers', 'critical', 2, 'headers', '"host"[^}]*"host"'],

  // 930 · local file inclusion
  ['930100', 'REQUEST-930', 'Path traversal attack (dot dot slash)', 'critical', 1, 'all', '(?:\\.\\.[/\\\\]|%2e%2e[/\\\\%]|%252e%252e)'],
  ['930110', 'REQUEST-930', 'Path traversal attack (unix sensitive file)', 'critical', 1, 'all', '(?:/etc/passwd|/etc/shadow|/etc/group|/root/\\.ssh|/proc/self)'],
  ['930120', 'REQUEST-930', 'OS file access attempt', 'critical', 1, 'all', '(?:win\\.ini|boot\\.ini|system32[/\\\\]|windows[/\\\\]system)'],
  ['930121', 'REQUEST-930', 'Access to process environment file', 'critical', 1, 'all', '/proc/self/environ'],
  ['930130', 'REQUEST-930', 'Restricted file access attempt', 'high', 1, 'all', '(?:\\.htaccess|\\.htpasswd|/\\.git/config|\\.env\\b|id_rsa)'],
  ['930140', 'REQUEST-930', 'PHP stream wrapper access', 'high', 2, 'all', '(?:php://(?:input|filter|fd)|expect://|phar://)'],
  ['930150', 'REQUEST-930', 'Relative path to parent directory', 'medium', 2, 'url', '(?:^|[/?&=])\\.\\.(?:[/?&=]|$)'],
  ['930160', 'REQUEST-930', 'Directory listing request', 'low', 3, 'url', '/(?:wp-content|uploads|files)/$'],

  // 931 · remote file inclusion
  ['931100', 'REQUEST-931', 'Remote file inclusion (URL in parameter)', 'critical', 1, 'all', '[?&][a-z0-9_]+=(?:https?|ftp)://'],
  ['931110', 'REQUEST-931', 'Common RFI parameter name used', 'high', 2, 'url', '[?&](?:file|page|include|require|path|doc|template|lang|conf)=(?:https?:)?//'],
  ['931120', 'REQUEST-931', 'Remote file inclusion (URL payload)', 'critical', 1, 'all', '(?:https?|ftp)://[^\\s"\']+\\?'],
  ['931130', 'REQUEST-931', 'Off-domain reference in parameter', 'medium', 3, 'all', '(?:href|src|action)\\s*=\\s*["\']?https?://'],

  // 932 · remote command execution
  ['932100', 'REQUEST-932', 'Remote command execution (unix command injection)', 'critical', 1, 'all', '[;|&`]\\s*(?:cat|ls|id|whoami|uname|ps|wget|curl|nc|bash|sh|python|perl|php)\\b'],
  ['932105', 'REQUEST-932', 'Unix command name used in parameter', 'high', 2, 'all', '[;|&]\\s*(?:chmod|chown|kill|sleep|ping|nslookup|dig|rm|mv|cp|touch|mkdir)\\b'],
  ['932110', 'REQUEST-932', 'Remote command execution (windows command injection)', 'critical', 1, 'all', '[;|&]\\s*(?:cmd(?:\\.exe)?|powershell(?:\\.exe)?|net\\s+user|tasklist|ipconfig|systeminfo)\\b'],
  ['932115', 'REQUEST-932', 'Windows command name used in parameter', 'high', 2, 'all', '(?:/c\\s+|&&\\s*)(?:dir|copy|del|type|findstr|reg\\s+query)\\b'],
  ['932120', 'REQUEST-932', 'Shell command substitution', 'critical', 1, 'all', '\\$\\([^)]{1,80}\\)'],
  ['932130', 'REQUEST-932', 'Shell expression expansion', 'high', 1, 'all', '\\$\\{[^}]{1,60}\\}'],
  ['932140', 'REQUEST-932', 'Windows FOR or IF command injection', 'medium', 3, 'all', '(?:for\\s+/f|if\\s+exist)\\b'],
  ['932150', 'REQUEST-932', 'Direct shell command execution (backticks)', 'critical', 1, 'all', '`[^`]{2,80}`'],
  ['932160', 'REQUEST-932', 'Unix shell code injection', 'high', 1, 'all', '(?:/bin/(?:sh|bash|dash)|\\$\\{IFS\\})'],
  ['932170', 'REQUEST-932', 'Shellshock attack', 'critical', 1, 'headers', '\\(\\)\\s*\\{\\s*:?\\s*;\\s*\\}'],
  ['932180', 'REQUEST-932', 'Restricted file upload attempt', 'high', 2, 'all', '\\.(?:php[0-9]?|phtml|jsp|aspx?|cgi|pl|exe|dll|so)(?:\\?|$|["\\s])'],

  // 933 · PHP injection
  ['933100', 'REQUEST-933', 'PHP injection (open tag)', 'critical', 1, 'all', '<\\?(?:php|=|\\s)'],
  ['933110', 'REQUEST-933', 'PHP script file upload', 'critical', 1, 'all', '\\.php[0-9]?(?:\\?|$|["\\s])'],
  ['933120', 'REQUEST-933', 'PHP configuration directive', 'high', 2, 'all', '(?:allow_url_include|allow_url_fopen|open_basedir|disable_functions)\\s*='],
  ['933130', 'REQUEST-933', 'PHP superglobal in request', 'medium', 3, 'all', '\\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\\b'],
  ['933140', 'REQUEST-933', 'PHP I/O stream access', 'high', 2, 'all', 'php://(?:input|filter|fd|memory|temp)'],
  ['933150', 'REQUEST-933', 'PHP high risk function call', 'critical', 1, 'all', '\\b(?:system|exec|shell_exec|passthru|popen|proc_open|eval|assert|create_function)\\s*\\('],
  ['933160', 'REQUEST-933', 'PHP call to high risk function', 'high', 1, 'all', '\\b(?:base64_decode|gzinflate|str_rot13|eval)\\s*\\(\\s*\\$'],
  ['933170', 'REQUEST-933', 'PHP object injection', 'high', 2, 'all', 'O:\\d+:"[A-Za-z_\\\\]+":\\d+:\\{'],
  ['933180', 'REQUEST-933', 'PHP variable function call', 'high', 3, 'all', '\\$[a-z_][a-z0-9_]*\\s*\\(\\s*\\$'],

  // 934 · Node.js injection
  ['934100', 'REQUEST-934', 'Node.js injection', 'critical', 1, 'all', '(?:child_process|require\\s*\\(\\s*["\'](?:child_process|fs|net)["\']\\))'],
  ['934110', 'REQUEST-934', 'Prototype pollution attempt', 'high', 2, 'all', '(?:__proto__|constructor\\s*\\[\\s*["\']prototype)'],
  ['934120', 'REQUEST-934', 'Code injection via eval', 'high', 2, 'all', '\\beval\\s*\\(\\s*(?:req|request|body|query|params)'],

  // 941 · cross-site scripting
  ['941100', 'REQUEST-941', 'XSS attack detected (libinjection)', 'critical', 1, 'all', '(?:<script|%3cscript|javascript:|onerror\\s*=|onload\\s*=|onfocus\\s*=)'],
  ['941110', 'REQUEST-941', 'XSS filter · script tag', 'critical', 1, 'all', '<\\s*script[^>]*>'],
  ['941120', 'REQUEST-941', 'XSS filter · event handler', 'critical', 1, 'all', '\\bon(?:error|load|click|mouseover|focus|blur|submit|change|input|toggle|animationstart)\\s*='],
  ['941130', 'REQUEST-941', 'XSS filter · attribute injection', 'high', 1, 'all', '["\']\\s*(?:on[a-z]+|style|src|href)\\s*='],
  ['941140', 'REQUEST-941', 'XSS filter · javascript URI', 'critical', 1, 'all', '(?:href|src|action|formaction)\\s*=\\s*["\']?\\s*(?:javascript|vbscript|data)\\s*:'],
  ['941150', 'REQUEST-941', 'XSS filter · disallowed HTML attributes', 'high', 2, 'all', '\\b(?:srcdoc|formaction|xmlns|xlink:href)\\s*='],
  ['941160', 'REQUEST-941', 'XSS filter · frame or embed tag', 'high', 1, 'all', '<\\s*(?:noscript|iframe|frame|object|embed|applet)[^>]*>'],
  ['941170', 'REQUEST-941', 'XSS filter · SVG', 'high', 1, 'all', '<\\s*svg[^>]*>'],
  ['941180', 'REQUEST-941', 'XSS filter · DOM injection', 'high', 2, 'all', '(?:document\\.(?:cookie|write|location)|innerHTML\\s*=|outerHTML\\s*=)'],
  ['941190', 'REQUEST-941', 'XSS filter · style tag or expression', 'high', 2, 'all', '(?:<\\s*style[^>]*>|expression\\s*\\()'],
  ['941210', 'REQUEST-941', 'XSS filter · obfuscated javascript', 'high', 2, 'all', '(?:&#x?[0-9a-f]{2,4};){3,}'],
  ['941230', 'REQUEST-941', 'XSS filter · embed or object tag', 'high', 2, 'all', '<\\s*(?:embed|object|param)[^>]*>'],
  ['941240', 'REQUEST-941', 'XSS filter · import or meta refresh', 'medium', 3, 'all', '<\\s*(?:import|meta)[^>]*(?:refresh|implementation)[^>]*>'],
  ['941260', 'REQUEST-941', 'XSS filter · meta refresh', 'medium', 3, 'all', 'http-equiv\\s*=\\s*["\']?refresh'],
  ['941270', 'REQUEST-941', 'XSS filter · link href to data URI', 'medium', 3, 'all', '<\\s*link[^>]*href\\s*=\\s*["\']?data:'],
  ['941280', 'REQUEST-941', 'XSS filter · base tag injection', 'medium', 3, 'all', '<\\s*base[^>]*>'],
  ['941310', 'REQUEST-941', 'XSS filter · malformed encoding', 'high', 3, 'all', '(?:\\xc0\\xbc|<\\x00)'],
  ['941330', 'REQUEST-941', 'XSS filter · IE filter bypass', 'medium', 3, 'all', '(?:vmlframe|behavior\\s*:\\s*url)'],
  ['941340', 'REQUEST-941', 'XSS filter · UTF-7 injection', 'high', 3, 'all', '\\+ADw-'],
  ['941350', 'REQUEST-941', 'XSS filter · protocol handler abuse', 'medium', 4, 'all', '(?:mocha|livescript|view-source)\\s*:'],

  // 942 · SQL injection
  ['942100', 'REQUEST-942', 'SQL injection attack detected (libinjection)', 'critical', 1, 'all', '(?:union[\\s/*+]+(?:all[\\s/*+]+)?select|\\bor\\s+[\'"]?\\d+[\'"]?\\s*=\\s*[\'"]?\\d+|\\band\\s+[\'"]?\\d+[\'"]?\\s*=\\s*[\'"]?\\d+)'],
  ['942110', 'REQUEST-942', 'SQL injection attack · common keywords', 'critical', 1, 'all', '(?:select\\s+[\\w*,\\s.]{1,60}\\s+from\\s+\\w|insert\\s+into\\s+\\w|update\\s+\\w+\\s+set\\s|delete\\s+from\\s+\\w|drop\\s+(?:table|database)\\s+\\w)'],
  ['942120', 'REQUEST-942', 'SQL injection attack · SQL operator', 'high', 2, 'all', '(?:--\\s|/\\*![0-9]|\\*/|;--)'],
  ['942130', 'REQUEST-942', 'SQL injection attack · tautology', 'critical', 1, 'all', '[\'"]\\s*(?:or|and)\\s+[\'"]?\\w+[\'"]?\\s*=\\s*[\'"]?\\w+'],
  ['942140', 'REQUEST-942', 'SQL injection attack · database name', 'high', 1, 'all', '(?:information_schema|pg_catalog|sys\\.tables|sysobjects|mysql\\.user)'],
  ['942150', 'REQUEST-942', 'SQL injection attack · function name', 'high', 1, 'all', '(?:load_file\\s*\\(|extractvalue\\s*\\(|updatexml\\s*\\(|pg_sleep\\s*\\(|dbms_pipe)'],
  ['942160', 'REQUEST-942', 'SQL injection attack · timing', 'critical', 1, 'all', '(?:sleep\\s*\\(\\s*\\d|benchmark\\s*\\(\\s*\\d|waitfor\\s+delay\\s+[\'"])'],
  ['942170', 'REQUEST-942', 'SQL injection attack · select from', 'high', 1, 'all', 'select\\s+[\\w\\s,*.]{1,80}\\s+from'],
  ['942180', 'REQUEST-942', 'SQL injection attack · basic auth bypass', 'critical', 1, 'all', '[\'"]\\s*(?:or|and)\\s+[\'"]?1[\'"]?\\s*=\\s*[\'"]?1'],
  ['942190', 'REQUEST-942', 'SQL injection attack · mssql code execution', 'critical', 1, 'all', '(?:exec\\s*\\(\\s*[\'"]|xp_cmdshell|sp_executesql)'],
  ['942200', 'REQUEST-942', 'SQL injection attack · comment obfuscation', 'high', 2, 'all', '(?:/\\*\\s*!?\\s*\\w+\\s*\\*/|\\bunion\\b[\\s\\S]{0,20}/\\*)'],
  ['942210', 'REQUEST-942', 'SQL injection attack · chained queries', 'high', 2, 'all', ';\\s*(?:select|insert|update|delete|drop|alter|create)\\b'],
  ['942230', 'REQUEST-942', 'SQL injection attack · conditional statement', 'high', 2, 'all', '(?:case\\s+when\\s+.{1,40}then|if\\s*\\(.{1,40},.{1,40},)'],
  ['942240', 'REQUEST-942', 'SQL injection attack · charset switch', 'medium', 3, 'all', '(?:char\\s*\\(\\s*\\d+\\s*\\)|charset\\s*=\\s*\\w+)'],
  ['942250', 'REQUEST-942', 'SQL injection attack · file write', 'critical', 1, 'all', '\\binto\\s+(?:out|dump)file\\b'],
  ['942260', 'REQUEST-942', 'SQL injection attack · auth bypass variant', 'critical', 1, 'all', '[\'"]\\s*=\\s*[\'"]?\\s*(?:or|and)\\s'],
  ['942270', 'REQUEST-942', 'SQL injection attack · mysql comment', 'medium', 2, 'all', '#[\\w\\s]{0,20}(?:select|union|or\\s+1)'],
  ['942280', 'REQUEST-942', 'SQL injection attack · postgres', 'high', 2, 'all', '(?:pg_sleep|copy\\s+.{1,30}\\s+from\\s+program|lo_import)'],
  ['942290', 'REQUEST-942', 'SQL injection attack · mongodb', 'high', 2, 'all', '(?:\\$where\\s*:|\\$ne\\s*:|\\$regex\\s*:)'],
  ['942300', 'REQUEST-942', 'SQL injection attack · error based', 'high', 2, 'all', '(?:extractvalue|updatexml|geometrycollection|polygon)\\s*\\('],
  ['942320', 'REQUEST-942', 'SQL injection attack · order by', 'medium', 3, 'all', 'order\\s+by\\s+\\d{1,3}\\s*(?:,|--|#|$)'],
  ['942330', 'REQUEST-942', 'SQL injection attack · having clause', 'medium', 3, 'all', 'having\\s+\\d+\\s*=\\s*\\d+'],
  ['942340', 'REQUEST-942', 'SQL injection attack · group by', 'medium', 3, 'all', 'group\\s+by\\s+\\d{1,3}\\s*(?:,|--)'],
  ['942360', 'REQUEST-942', 'SQL injection attack · hex encoding', 'medium', 3, 'all', '0x(?:[0-9a-f]{2}){4,}'],
  ['942370', 'REQUEST-942', 'SQL injection attack · char function', 'medium', 3, 'all', '\\bchar\\s*\\(\\s*\\d+\\s*(?:,\\s*\\d+\\s*){2,}\\)'],
  ['942380', 'REQUEST-942', 'SQL injection attack · concat function', 'medium', 3, 'all', '\\bconcat\\s*\\(\\s*(?:char|0x|[\'"])'],
  ['942390', 'REQUEST-942', 'SQL injection attack · cast', 'medium', 3, 'all', '\\bcast\\s*\\(.{1,40}\\s+as\\s+(?:char|varchar|int)'],
  ['942400', 'REQUEST-942', 'SQL injection attack · declare', 'medium', 3, 'all', '\\bdeclare\\s+@\\w+'],
  ['942430', 'REQUEST-942', 'SQL injection attack · restricted characters', 'low', 3, 'url', '[<>"\';]'],
  ['942440', 'REQUEST-942', 'SQL comment sequence detected', 'medium', 2, 'all', '/\\*\\s*(?:select|union|insert|update|delete)'],
  ['942470', 'REQUEST-942', 'SQL injection attack · quoted string', 'medium', 3, 'all', '[\'"]\\s*;\\s*(?:select|union|drop)'],
  ['942480', 'REQUEST-942', 'SQL injection attack · union all', 'critical', 1, 'all', 'union\\s+all\\s+select'],

  // 943 · session fixation
  ['943100', 'REQUEST-943', 'Session fixation · cookie value injection', 'high', 2, 'headers', '"(?:cookie|set-cookie)"\\s*:\\s*"[^"]*(?:<|%3c|\\$\\(|;\\s*path=)'],
  ['943110', 'REQUEST-943', 'Session ID in request parameter', 'medium', 3, 'url', '[?&](?:sessionid|session_id|jsessionid|phpsessid)='],
  ['943120', 'REQUEST-943', 'Session fixation attempt', 'high', 3, 'url', '[?&](?:sid|sessid)=[a-z0-9]{16,}'],

  // 944 · Java attack
  ['944100', 'REQUEST-944', 'Java serialized object in request', 'critical', 1, 'all', '(?:rO0AB|\\xac\\xed\\x00\\x05)'],
  ['944110', 'REQUEST-944', 'Java deserialization payload', 'critical', 2, 'all', '(?:java\\.lang\\.Runtime|java\\.lang\\.ProcessBuilder)'],
  ['944120', 'REQUEST-944', 'Java expression injection (SpEL)', 'critical', 1, 'all', '(?:T\\(java\\.lang\\.Runtime\\)|\\$\\{\\s*T\\()'],
  ['944130', 'REQUEST-944', 'Suspicious Java class in request', 'high', 3, 'all', '(?:com\\.sun\\.org\\.apache|org\\.apache\\.commons\\.collections)'],
  ['944200', 'REQUEST-944', 'Java deserialization magic bytes', 'critical', 2, 'all', '(?:\\xac\\xed|aced0005)'],
  ['944240', 'REQUEST-944', 'Java serialized data in parameter', 'high', 3, 'url', '(?:rO0AB|aced0005)'],
  ['944250', 'REQUEST-944', 'Java runtime exec injection', 'critical', 1, 'all', 'Runtime\\.getRuntime\\(\\)\\.exec'],
  ['944260', 'REQUEST-944', 'Log4Shell JNDI injection', 'critical', 1, 'all', '\\$\\{\\s*jndi\\s*:'],
  ['944270', 'REQUEST-944', 'Log4j obfuscated JNDI lookup', 'critical', 1, 'all', '\\$\\{[^}]{0,40}(?:jndi|ldap|rmi)\\s*:'],
  ['944280', 'REQUEST-944', 'Spring4Shell class loader access', 'critical', 1, 'all', 'class\\.module\\.classLoader'],

  // 955 · web shells
  ['955100', 'REQUEST-955', 'Web shell file name detected', 'critical', 1, 'url', '(?:c99|r57|b374k|webshell|wso)\\.(?:php|jsp|asp|aspx)'],
  ['955110', 'REQUEST-955', 'Web shell parameter detected', 'high', 2, 'all', '[?&](?:cmd|exec|shell|command|passthru|system)='],
  ['955120', 'REQUEST-955', 'Web shell function call detected', 'critical', 1, 'all', '(?:eval\\s*\\(\\s*base64_decode|assert\\s*\\(\\s*\\$_POST)'],
  ['955130', 'REQUEST-955', 'Suspicious upload parameter', 'medium', 3, 'all', '[?&](?:upload|filename)=[^&]*\\.(?:php|jsp|exe|sh)']
]

export const MANAGED_RULES = RULES.map(([id, group, name, severity, paranoia, scope, source]) => ({
  key: `CRS-${id}`,
  group,
  name,
  severity,
  paranoia,
  scope,
  source,
  score: SEVERITY_SCORE[severity] ?? 3,
  action: 'block'
}))

export const RATE_RULE = {
  key: 'CRS-901100',
  name: 'Rate limit exceeded',
  category: 'RateLimit',
  severity: 'medium',
  action: 'block'
}

export const CATEGORIES = ['Protocol', 'Scanner', 'Traversal', 'RFI', 'RCE', 'PHP', 'Java', 'XSS', 'SQLi', 'Session', 'WebShell', 'Bot', 'RateLimit', 'Custom', 'Access']

export const SEVERITIES = ['low', 'medium', 'high', 'critical']

const compiled = new Map()
export function matcher (rule) {
  if (!compiled.has(rule.key)) compiled.set(rule.key, new RegExp(rule.source, 'i'))
  return compiled.get(rule.key)
}

export function compileAll () {
  for (const rule of MANAGED_RULES) matcher(rule)
  return MANAGED_RULES.length
}
