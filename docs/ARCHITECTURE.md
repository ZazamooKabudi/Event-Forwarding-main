# WEF Security Analytics Platform — Architecture Guide

## Overview

WEF (Windows Event Forwarding) Security Analytics Platform is a fully on-premise, enterprise-grade security monitoring system that collects, analyzes, and presents Windows security events using AI-assisted threat detection — with **zero internet connectivity required**.

---

## Architecture Summary

```
┌──────────────────────────────────────────────────────────────────────┐
│                    WEF Server (Port 5199)                            │
│                                                                      │
│  ┌──────────────┐  ┌──────────────┐  ┌─────────────────────────┐   │
│  │ Blazor Server│  │ REST API     │  │ SignalR Hub              │   │
│  │ (UI/Browser) │  │ (Controllers)│  │ (Real-time push)        │   │
│  └──────┬───────┘  └──────┬───────┘  └──────────┬──────────────┘   │
│         │                 │                       │                  │
│  ┌──────▼─────────────────▼───────────────────────▼──────────────┐  │
│  │                    Application Services                         │  │
│  │  ┌────────────┐  ┌─────────────┐  ┌──────────────────────┐   │  │
│  │  │ Polling    │  │ AI Analysis │  │ Active Directory      │   │  │
│  │  │ Engine     │  │ Engine      │  │ Service               │   │  │
│  │  └────────────┘  └─────────────┘  └──────────────────────┘   │  │
│  └────────────────────────────────────────────────────────────────┘  │
│                                                                      │
│  ┌──────────────────────────────────────────────────────────────┐   │
│  │           Data Layer (Entity Framework Core)                  │   │
│  │           SQLite + SQLCipher (AES-256 encrypted)             │   │
│  └──────────────────────────────────────────────────────────────┘   │
└──────────────────────────────────────────────────────────────────────┘
         │                              │
         ▼ WMI / WinRM                  ▼ LDAP/Kerberos
┌────────────────┐            ┌─────────────────────┐
│ Windows Hosts  │            │  Active Directory    │
│ (No agent)     │            │  Domain Controller   │
└────────────────┘            └─────────────────────┘
```

---

## Components

### WEF.Core
Domain models, interfaces, enums, and constants shared across all modules.
- `Computer`, `WindowsEvent`, `Alert`, `Incident`, `EventRule`, `ApplicationUser`
- MITRE ATT&CK mappings for all 80+ monitored event IDs
- Role-based access control enums and interfaces

### WEF.Data
Data persistence layer using Entity Framework Core with SQLCipher-encrypted SQLite.
- `ApplicationDbContext` — all entity configurations and indexes
- `DatabaseEncryptionService` — AES-256 database encryption via DPAPI-protected key
- `CredentialEncryption` — machine-bound credential encryption
- `DatabaseInitializer` — seeds default admin user, system config, and all event rules

### WEF.Collection
Event collection engine running as a .NET BackgroundService.
- `PollingEngine` — orchestrates collection, manages concurrency and backoff
- `WmiEventCollector` — collects events via WMI (Win32_NTLogEvent)
- `ConnectivityMonitor` — ICMP ping + TCP port checks (WMI/WinRM)
- `EventDeduplicator` — time-windowed hash-based deduplication

### WEF.AI
Fully offline, rule-based AI analysis engine (no ML model files required).
- `AIAnalysisService` — per-event analysis with full context
- `CorrelationEngine` — multi-event pattern detection
- `ThreatDetector` — host-level threat assessment over time windows

### WEF.ActiveDirectory
LDAP-based Active Directory integration.
- `ActiveDirectoryService` — computer discovery, OU filtering, multi-domain

### WEF.Server
ASP.NET Core host with Blazor Server UI.
- REST API controllers: Auth, Computers, Events, Alerts, Dashboard, Settings
- Security middleware: headers, rate limiting, audit logging
- SignalR hub for real-time event streaming
- Blazor pages for all UI components

---

## Security Design

### Authentication
- JWT Bearer tokens (HMAC-SHA256 signed)
- Argon2id password hashing (64K memory, 4 iterations)
- Account lockout after 5 failures (30 min)
- Refresh token rotation
- Forced password change on first login

### Authorization
Five-level RBAC hierarchy:
1. **Viewer** — Read-only access to events and dashboards
2. **Analyst** — Acknowledge/resolve alerts, add comments
3. **Senior Analyst** — False positive classification, suppression
4. **Admin** — Computer management, rule configuration
5. **Super Admin** — User management, system configuration

### Data Protection
- SQLite database encrypted with SQLCipher (AES-256)
- Database key stored as DPAPI-protected file (LocalMachine scope)
- Collection credentials encrypted with DPAPI + machine-bound entropy
- Audit log for all sensitive operations
- Security headers (CSP, X-Frame-Options, HSTS, etc.)

### Network Security
- Rate limiting: 10 requests/min on login, 1000 req/min on API
- Input validation on all endpoints
- SQL injection prevention via parameterized EF Core queries
- Command injection prevention via no shell execution
- Hostname validation (regex whitelist)
- No CORS (single-origin application)

---

## Event Collection Flow

```
Every 30 seconds (configurable):

1. Check next-poll-time per computer
2. For each due computer (up to 50 parallel):
   a. ICMP ping (3s timeout)
   b. TCP probe WinRM:5985 and WMI:135
   c. WMI query: Win32_NTLogEvent WHERE EventCode IN (...) AND RecordNumber > {bookmark}
   d. Parse and sanitize event fields
   e. Deduplication check (5-min window)
   f. AI analysis
   g. Alert generation
   h. Store to database
   i. Push to SignalR clients
3. Update computer bookmark (LastEventRecordId)
4. Apply exponential backoff on failure (max 1 hour)
```

---

## AI Analysis Engine

The AI engine operates entirely offline using a structured knowledge base:

### Per-Event Analysis (AIAnalysisService)
For each event, the engine produces:
1. **Event Meaning** — Plain-language explanation of what occurred
2. **Trigger** — What system action generated the event
3. **Malicious Assessment** — Boolean + reasoning
4. **Attack Techniques** — Applicable MITRE ATT&CK techniques
5. **False Positive Causes** — Common benign explanations
6. **Investigation Steps** — Analyst-grade investigation checklist
7. **Remediation Steps** — Specific remediation actions
8. **Severity** — Contextual severity (not just rule-level)
9. **Confidence Score** — 0.0–1.0 based on contextual indicators
10. **Threat Hunting** — Proactive detection queries

### Event Correlation (CorrelationEngine)
Detects multi-event attack patterns:
- Brute force followed by success
- Lateral movement chains
- Persistence after suspicious logon
- Defense evasion sequences
- PowerShell attack chains
- WMI persistence installation

### Host Threat Detection (ThreatDetector)
Time-window based analysis per host:
- Brute force (>10 failures in window, or password spray)
- Lateral movement (multiple network logons, explicit creds)
- Persistence (services, tasks, WMI subscriptions)
- Credential dumping (PowerShell keywords)
- Defense evasion (log clearing, Defender disable)
- Ransomware (shadow copy deletion, mass file access)

---

## Database Schema (Key Tables)

| Table | Description |
|-------|-------------|
| Computers | Monitored systems with status, risk, bookmarks |
| WindowsEvents | Collected events with AI analysis |
| EventRules | Monitoring rules with MITRE mappings |
| Alerts | Generated alerts with AI recommendations |
| Incidents | Correlated alert groupings |
| ApplicationUsers | Platform users with hashed passwords |
| AuditLogs | All sensitive operations log |
| SystemConfigurations | Key-value platform settings |
| DomainConfigurations | Active Directory domain settings |
| CollectionCredentials | Encrypted collection credentials |

---

## Default Event Monitoring

80+ event IDs across 15 categories:
- **Authentication**: 4624, 4625, 4634, 4647, 4648, 4672, 4768, 4769, 4771, 4776
- **Account Management**: 4720, 4722, 4725, 4726, 4728, 4729, 4732, 4733, 4738
- **Process Execution**: 4688, 4689
- **PowerShell**: 400, 403, 4103, 4104, 4105, 4106
- **Windows Defender**: 1116, 1117, 5001, 5004, 5010, 5012
- **Services**: 4697, 7045, 7036
- **Scheduled Tasks**: 4698, 4699, 4700, 4701, 4702
- **Remote Desktop**: 1149, 21, 24, 25, 39, 40
- **USB**: 6416, 4663
- **WMI**: 5857, 5858, 5859, 5860, 5861
- **File Access**: 4656, 4658, 4663
- **Firewall**: 5152, 5156, 5157
- **Event Tampering**: 1102, 104, 6008, 7031, 7034
- **Shares**: 5140, 5145
- **BitLocker**: 24577, 24588, 24620

---

## Network Requirements

### Inbound (to WEF Server)
- TCP 5199 — Platform web UI and API

### Outbound (from WEF Server to targets)
- ICMP — Ping
- TCP 135 — WMI/RPC
- TCP 5985 — WinRM (HTTP)
- TCP 5986 — WinRM (HTTPS, if TLS enabled)
- TCP 389/636 — LDAP/LDAPS (for AD discovery)
- TCP 88 — Kerberos (if domain authentication)

**No internet access required. No external services.**

---

## Performance Guidelines

| Environment | Recommended Spec |
|-------------|-----------------|
| Up to 100 endpoints | 2 vCPU, 4GB RAM, 50GB SSD |
| 100-500 endpoints | 4 vCPU, 8GB RAM, 200GB SSD |
| 500-2000 endpoints | 8 vCPU, 16GB RAM, 500GB SSD |
| 2000+ endpoints | 16 vCPU, 32GB RAM, 1TB SSD |

Polling is async/parallel (default 50 concurrent). Each poll cycle is
bounded by the timeout (default 60s per host). With 50 parallel and 30s
interval, the engine can sustain ~100 endpoints. Scale by increasing
`polling.max_parallel` in settings.

Database performance is maintained through:
- Indexed columns on all frequent queries
- Event retention policy (90 days default)
- SQLite WAL mode enabled by EF Core
- Periodic VACUUM on schedule

---

## Backup & Recovery

### Automatic Backup
Configure scheduled backups via Settings > Backup:
- Database backup (SQLite copy)
- Configuration backup
- Encrypted export

### Manual Backup
```powershell
Stop-Service WEFSecurityAnalytics
Copy-Item "C:\ProgramData\WEF\data\*" "D:\Backups\WEF\" -Recurse
Start-Service WEFSecurityAnalytics
```

### Restore
```powershell
Stop-Service WEFSecurityAnalytics
Copy-Item "D:\Backups\WEF\*" "C:\ProgramData\WEF\data\" -Recurse -Force
Start-Service WEFSecurityAnalytics
```
