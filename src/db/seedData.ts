export const INITIAL_SIGMA_RULES = [
  {
    ruleUid: 'sigma-sp94-001',
    title: 'Encoded PowerShell Command Execution',
    description: 'Detects suspicious PowerShell execution with Base64 encoded payload flags commonly used in initial access and living-off-the-land attacks.',
    status: 'stable',
    level: 'critical',
    logsourceProduct: 'windows',
    logsourceCategory: 'process_creation',
    mitreTactic: 'Execution',
    mitreTechnique: 'T1059.001',
    matchField: 'any',
    matchKeywords: ['-encodedcommand', ' -enc ', 'frombase64string', 'bypass -nop'],
    enabled: true,
    yamlContent: `title: Encoded PowerShell Command Execution
id: sigma-sp94-001
status: stable
description: Detects PowerShell execution with obfuscated Base64 encoded command arguments.
author: spytech94 SOC
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith:
      - '\\powershell.exe'
      - '\\pwsh.exe'
    CommandLine|contains:
      - '-encodedcommand'
      - ' -enc '
      - 'frombase64string'
      - 'bypass -nop'
  condition: selection
level: critical
tags:
  - attack.execution
  - attack.t1059.001`,
  },
  {
    ruleUid: 'sigma-sp94-002',
    title: 'SSH Brute Force Authentication Burst',
    description: 'Flags repeated failed SSH authentication attempts or invalid user probes captured by Filebeat auth.log streams.',
    status: 'stable',
    level: 'high',
    logsourceProduct: 'linux',
    logsourceCategory: 'auth',
    mitreTactic: 'Credential Access',
    mitreTechnique: 'T1110.001',
    matchField: 'any',
    matchKeywords: ['failed password', 'invalid user', 'ssh brute', 'authentication failure'],
    enabled: true,
    yamlContent: `title: SSH Brute Force Authentication Burst
id: sigma-sp94-002
status: stable
description: Detects repeated failed SSH logins indicating password spraying or brute force activity.
author: spytech94 SOC
logsource:
  category: auth
  product: linux
detection:
  selection:
    message|contains:
      - 'failed password'
      - 'invalid user'
      - 'ssh brute'
      - 'authentication failure'
  condition: selection
level: high
tags:
  - attack.credential_access
  - attack.t1110.001`,
  },
  {
    ruleUid: 'sigma-sp94-003',
    title: 'Suricata ET Malware C2 Beacon',
    description: 'Correlates Suricata IDS alerts matching command-and-control beaconing, reverse shells, or trojan check-in traffic.',
    status: 'stable',
    level: 'critical',
    logsourceProduct: 'network',
    logsourceCategory: 'ids',
    mitreTactic: 'Command and Control',
    mitreTechnique: 'T1071.001',
    matchField: 'any',
    matchKeywords: ['c2 beacon', 'cobalt strike', 'reverse shell', 'et malware', 'trojan'],
    enabled: true,
    yamlContent: `title: Suricata ET Malware C2 Beacon
id: sigma-sp94-003
status: stable
description: Detects outbound command and control beaconing signatures raised by Suricata EVE JSON alerts.
author: spytech94 SOC
logsource:
  category: ids
  product: network
detection:
  selection:
    alert.signature|contains:
      - 'c2 beacon'
      - 'cobalt strike'
      - 'reverse shell'
      - 'et malware'
      - 'trojan'
  condition: selection
level: critical
tags:
  - attack.command_and_control
  - attack.t1071.001`,
  },
  {
    ruleUid: 'sigma-sp94-004',
    title: 'LSASS Credential Dumping Access',
    description: 'Identifies Sysmon Event ID 10 process access targeting lsass.exe memory indicative of credential harvesting tools.',
    status: 'stable',
    level: 'critical',
    logsourceProduct: 'windows',
    logsourceCategory: 'process_access',
    mitreTactic: 'Credential Access',
    mitreTechnique: 'T1003.001',
    matchField: 'any',
    matchKeywords: ['lsass', 'mimikatz', 'sekurlsa', 'procdump'],
    enabled: true,
    yamlContent: `title: LSASS Credential Dumping Access
id: sigma-sp94-004
status: stable
description: Detects process access or memory dump utilities targeting Windows LSASS.
author: spytech94 SOC
logsource:
  category: process_access
  product: windows
detection:
  selection:
    CommandLine|contains:
      - 'lsass'
      - 'mimikatz'
      - 'sekurlsa'
      - 'procdump'
  condition: selection
level: critical
tags:
  - attack.credential_access
  - attack.t1003.001`,
  },
  {
    ruleUid: 'sigma-sp94-005',
    title: 'SQL Injection Probe in HTTP Access Logs',
    description: 'Matches common SQL injection payloads inside web proxy and Nginx access logs collected via Filebeat.',
    status: 'stable',
    level: 'medium',
    logsourceProduct: 'web',
    logsourceCategory: 'proxy',
    mitreTactic: 'Initial Access',
    mitreTechnique: 'T1190',
    matchField: 'any',
    matchKeywords: ['union select', 'or 1=1', 'information_schema', 'sqlmap'],
    enabled: true,
    yamlContent: `title: SQL Injection Probe in HTTP Access Logs
id: sigma-sp94-005
status: stable
description: Flags HTTP requests carrying SQL injection keywords or automated scanner signatures.
author: spytech94 SOC
logsource:
  category: proxy
  product: web
detection:
  selection:
    message|contains:
      - 'union select'
      - 'or 1=1'
      - 'information_schema'
      - 'sqlmap'
  condition: selection
level: medium
tags:
  - attack.initial_access
  - attack.t1190`,
  },
  {
    ruleUid: 'sigma-sp94-006',
    title: 'Windows Security Event Log Cleared',
    description: 'Alerts when Winlogbeat observes Event ID 1102 or wevtutil commands clearing audit logs for defense evasion.',
    status: 'stable',
    level: 'high',
    logsourceProduct: 'windows',
    logsourceCategory: 'security',
    mitreTactic: 'Defense Evasion',
    mitreTechnique: 'T1070.001',
    matchField: 'any',
    matchKeywords: ['1102', 'wevtutil', 'audit log was cleared', 'clear-eventlog'],
    enabled: true,
    yamlContent: `title: Windows Security Event Log Cleared
id: sigma-sp94-006
status: stable
description: Detects clearing of Windows Security or System event logs.
author: spytech94 SOC
logsource:
  category: security
  product: windows
detection:
  selection:
    message|contains:
      - '1102'
      - 'wevtutil'
      - 'audit log was cleared'
      - 'clear-eventlog'
  condition: selection
level: high
tags:
  - attack.defense_evasion
  - attack.t1070.001`,
  },
];

export const INITIAL_THREAT_IOCS = [
  {
    indicator: '198.51.100.42',
    type: 'ip',
    source: 'abuseipdb',
    confidence: 96,
    category: 'C2 Botnet Infrastructure',
    country: 'NL',
    tags: ['c2', 'botnet', 'cobalt-strike'],
    description: 'RFC 5737 documentation indicator mapped to outbound beacon signature tests.',
  },
  {
    indicator: '203.0.113.88',
    type: 'ip',
    source: 'abuseipdb',
    confidence: 91,
    category: 'SSH Brute Force Scanner',
    country: 'DE',
    tags: ['ssh', 'bruteforce', 'scanner'],
    description: 'Repeated automated password spray origin across Linux bastion gateways.',
  },
  {
    indicator: '192.0.2.155',
    type: 'ip',
    source: 'misp',
    confidence: 88,
    category: 'Web Application Exploitation',
    country: 'US',
    tags: ['sqli', 'sqlmap', 'recon'],
    description: 'MISP event correlation for automated SQL injection probing activity.',
  },
  {
    indicator: 'update-cdn.example-threat.test',
    type: 'domain',
    source: 'misp',
    confidence: 94,
    category: 'Staging Dropper Domain',
    country: 'XX',
    tags: ['dropper', 'powershell', 'dns'],
    description: 'Synthetic test indicator used for DNS exfiltration and dropper detection drills.',
  },
  {
    indicator: '44d88612fea8a8f36de82e1278abb02f1b4c2d5e6f7a8b9c0d1e2f3a4b5c6d7e',
    type: 'sha256',
    source: 'internal',
    confidence: 99,
    category: 'Credential Dumper Binary',
    country: 'XX',
    tags: ['lsass', 'malware', 'hash'],
    description: 'Baseline validation hash for endpoint Sysmon file creation alerts.',
  },
];

export const INITIAL_COLLECTORS = [
  {
    name: 'win-dc01-sysmon',
    type: 'sysmon',
    host: 'WIN-DC01.spytech94.local',
    endpoint: '/api/ingest',
    status: 'active',
    eventsIngested: 0,
    configYaml: `<!-- Sysmon Config Snippet (spytech94 SIEM) -->
<Sysmon schemaversion="4.90">
  <EventFiltering>
    <ProcessCreate onmatch="include">
      <Image condition="end with">powershell.exe</Image>
      <Image condition="end with">cmd.exe</Image>
      <Image condition="end with">wevtutil.exe</Image>
    </ProcessCreate>
    <ProcessAccess onmatch="include">
      <TargetImage condition="is">C:\\Windows\\system32\\lsass.exe</TargetImage>
    </ProcessAccess>
    <NetworkConnect onmatch="include">
      <DestinationPort condition="is">4444</DestinationPort>
      <DestinationPort condition="is">8443</DestinationPort>
    </NetworkConnect>
  </EventFiltering>
</Sysmon>`,
  },
  {
    name: 'win-workstations-winlogbeat',
    type: 'winlogbeat',
    host: 'WIN-FLEET-GW.spytech94.local',
    endpoint: '/api/ingest',
    status: 'active',
    eventsIngested: 0,
    configYaml: `winlogbeat.event_logs:
  - name: Security
    ignore_older: 24h
    event_id: 4624, 4625, 4688, 1102
  - name: Microsoft-Windows-Sysmon/Operational
output.http:
  hosts: ["\${SPYTECH94_INGEST_URL}"]
  headers:
    X-Ingest-Token: "\${SPYTECH94_TOKEN}"
    Content-Type: "application/json"`,
  },
  {
    name: 'linux-edge-filebeat',
    type: 'filebeat',
    host: 'edge-proxy-01.spytech94.local',
    endpoint: '/api/ingest',
    status: 'active',
    eventsIngested: 0,
    configYaml: `filebeat.inputs:
  - type: filestream
    id: linux-auth
    paths:
      - /var/log/auth.log
      - /var/log/nginx/access.log
    fields:
      source: filebeat
      env: production
processors:
  - add_host_metadata: ~
output.kafka:
  hosts: ["kafka:9092"]
  topic: "siem.raw.filebeat"`,
  },
  {
    name: 'core-ids-suricata',
    type: 'suricata',
    host: 'ids-sensor-01.spytech94.local',
    endpoint: '/api/ingest',
    status: 'active',
    eventsIngested: 0,
    configYaml: `outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert:
            tagged-packets: yes
        - dns
        - tls
        - flow
# Shipped via Filebeat Suricata module -> Kafka topic siem.raw.suricata`,
  },
];

export const INITIAL_SAMPLE_LOGS = [
  {
    eventId: 'evt-sp94-seed-1001',
    source: 'sysmon',
    host: 'FIN-WS-14.spytech94.local',
    sourceIp: '10.14.2.19',
    destIp: '198.51.100.42',
    destPort: 443,
    protocol: 'TCP',
    eventType: 'ProcessCreate (ID 1)',
    action: 'executed',
    username: 'SPYTECH94\\m.patel',
    processName: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    commandLine: 'powershell.exe -nop -w hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA',
    severity: 'critical',
    message: 'Encoded PowerShell command spawned with hidden window targeting staging host 198.51.100.42',
    rawJson: { event_id: 1, parent_image: 'winword.exe', integrity_level: 'Medium' },
    indexedIn: 'postgresql',
    minutesAgo: 6,
  },
  {
    eventId: 'evt-sp94-seed-1002',
    source: 'suricata',
    host: 'ids-sensor-01.spytech94.local',
    sourceIp: '10.14.2.19',
    destIp: '198.51.100.42',
    destPort: 443,
    protocol: 'TLS',
    eventType: 'EVE Alert',
    action: 'alerted',
    username: null,
    processName: null,
    commandLine: null,
    severity: 'critical',
    message: 'ET MALWARE Cobalt Strike Malleable C2 Beacon Outbound Traffic Detected',
    rawJson: { sid: 2028831, category: 'A Network Trojan was detected', tls_sni: 'update-cdn.example-threat.test' },
    indexedIn: 'postgresql',
    minutesAgo: 12,
  },
  {
    eventId: 'evt-sp94-seed-1003',
    source: 'filebeat',
    host: 'bastion-02.spytech94.local',
    sourceIp: '203.0.113.88',
    destIp: '10.0.1.12',
    destPort: 22,
    protocol: 'TCP',
    eventType: 'SSH Auth',
    action: 'denied',
    username: 'root',
    processName: 'sshd',
    commandLine: null,
    severity: 'high',
    message: 'Failed password for invalid user admin from 203.0.113.88 port 51920 ssh2 (18 attempts in 60s)',
    rawJson: { facility: 'authpriv', attempts: 18 },
    indexedIn: 'postgresql',
    minutesAgo: 21,
  },
  {
    eventId: 'evt-sp94-seed-1004',
    source: 'winlogbeat',
    host: 'WIN-DC01.spytech94.local',
    sourceIp: '10.0.0.10',
    destIp: '10.0.0.10',
    destPort: null,
    protocol: 'LOCAL',
    eventType: 'Event ID 1102',
    action: 'cleared',
    username: 'SPYTECH94\\svc_backup',
    processName: 'wevtutil.exe',
    commandLine: 'wevtutil.exe cl Security',
    severity: 'high',
    message: 'The audit log was cleared via wevtutil.exe by SPYTECH94\\svc_backup',
    rawJson: { event_code: 1102, channel: 'Security' },
    indexedIn: 'postgresql',
    minutesAgo: 35,
  },
  {
    eventId: 'evt-sp94-seed-1005',
    source: 'filebeat',
    host: 'edge-proxy-01.spytech94.local',
    sourceIp: '192.0.2.155',
    destIp: '10.0.8.25',
    destPort: 443,
    protocol: 'HTTPS',
    eventType: 'HTTP Access',
    action: 'blocked',
    username: null,
    processName: 'nginx',
    commandLine: null,
    severity: 'medium',
    message: 'GET /api/v1/accounts?id=1%20UNION%20SELECT%20username,password%20FROM%20information_schema.tables',
    rawJson: { status: 403, user_agent: 'sqlmap/1.8.2' },
    indexedIn: 'postgresql',
    minutesAgo: 48,
  },
  {
    eventId: 'evt-sp94-seed-1006',
    source: 'sysmon',
    host: 'DEV-LT-09.spytech94.local',
    sourceIp: '10.14.6.44',
    destIp: '10.0.0.10',
    destPort: 389,
    protocol: 'TCP',
    eventType: 'ProcessAccess (ID 10)',
    action: 'alerted',
    username: 'SPYTECH94\\d.kim',
    processName: 'C:\\Temp\\procdump64.exe',
    commandLine: 'procdump64.exe -accepteula -ma lsass.exe C:\\Temp\\lsass.dmp',
    severity: 'critical',
    message: 'Suspicious memory read access targeting lsass.exe using procdump64.exe',
    rawJson: { event_id: 10, granted_access: '0x1010' },
    indexedIn: 'postgresql',
    minutesAgo: 62,
  },
  {
    eventId: 'evt-sp94-seed-1007',
    source: 'suricata',
    host: 'ids-sensor-01.spytech94.local',
    sourceIp: '10.14.3.71',
    destIp: '10.0.2.53',
    destPort: 53,
    protocol: 'UDP',
    eventType: 'DNS Query',
    action: 'allowed',
    username: null,
    processName: null,
    commandLine: null,
    severity: 'low',
    message: 'DNS A query resolved internally for packages.spytech94.local',
    rawJson: { rrtype: 'A', rcode: 'NOERROR' },
    indexedIn: 'postgresql',
    minutesAgo: 74,
  },
  {
    eventId: 'evt-sp94-seed-1008',
    source: 'winlogbeat',
    host: 'WIN-DC01.spytech94.local',
    sourceIp: '10.14.1.15',
    destIp: '10.0.0.10',
    destPort: 88,
    protocol: 'TCP',
    eventType: 'Event ID 4624',
    action: 'allowed',
    username: 'SPYTECH94\\a.nguyen',
    processName: 'lsass.exe',
    commandLine: null,
    severity: 'low',
    message: 'Successful Kerberos logon type 3 recorded for SPYTECH94\\a.nguyen',
    rawJson: { event_code: 4624, logon_type: 3 },
    indexedIn: 'postgresql',
    minutesAgo: 91,
  },
];
