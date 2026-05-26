namespace WEF.Core.Enums;

public enum Severity
{
    Informational = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
}

public enum ComputerStatus
{
    Unknown = 0,
    Online = 1,
    Offline = 2,
    Unreachable = 3,
    AuthFailed = 4,
    Degraded = 5
}

public enum AlertStatus
{
    New = 0,
    Acknowledged = 1,
    Investigating = 2,
    Resolved = 3,
    FalsePositive = 4,
    Suppressed = 5
}

public enum CollectionState
{
    NotStarted = 0,
    Active = 1,
    Paused = 2,
    Error = 3,
    Disabled = 4
}

public enum UserRole
{
    Viewer = 0,
    Analyst = 1,
    SeniorAnalyst = 2,
    Admin = 3,
    SuperAdmin = 4
}

public enum IncidentStatus
{
    Open = 0,
    Triaging = 1,
    Investigating = 2,
    Contained = 3,
    Remediated = 4,
    Closed = 5,
    FalsePositive = 6
}

public enum ThreatCategory
{
    None = 0,
    BruteForce = 1,
    LateralMovement = 2,
    PrivilegeEscalation = 3,
    Persistence = 4,
    CredentialDumping = 5,
    PowerShellAbuse = 6,
    LOLBin = 7,
    Ransomware = 8,
    DataExfiltration = 9,
    DefenseEvasion = 10,
    Discovery = 11,
    Execution = 12,
    CommandAndControl = 13,
    EventTampering = 14,
    UnauthorizedAccess = 15,
    MalwareDetection = 16,
    SuspiciousService = 17,
    ScheduledTaskAbuse = 18,
    WmiAbuse = 19,
    UsbThreat = 20
}

public enum PingStatus
{
    Unknown = 0,
    Reachable = 1,
    Unreachable = 2,
    Timeout = 3
}

public enum SyslogSubsystem
{
    DeviceControl = 0,
    AntiVirus = 1
}

public enum AuditAction
{
    Login = 0,
    Logout = 1,
    FailedLogin = 2,
    PasswordChange = 3,
    UserCreated = 4,
    UserModified = 5,
    UserDeleted = 6,
    RuleCreated = 7,
    RuleModified = 8,
    RuleDeleted = 9,
    ComputerAdded = 10,
    ComputerRemoved = 11,
    AlertAcknowledged = 12,
    AlertResolved = 13,
    IncidentCreated = 14,
    IncidentUpdated = 15,
    ConfigurationChanged = 16,
    ExportPerformed = 17,
    BulkOperation = 18,
    ApiAccess = 19
}
