namespace WEF.Core.Constants;

public static class MitreAttack
{
    public static class Tactics
    {
        public const string InitialAccess = "Initial Access";
        public const string Execution = "Execution";
        public const string Persistence = "Persistence";
        public const string PrivilegeEscalation = "Privilege Escalation";
        public const string DefenseEvasion = "Defense Evasion";
        public const string CredentialAccess = "Credential Access";
        public const string Discovery = "Discovery";
        public const string LateralMovement = "Lateral Movement";
        public const string Collection = "Collection";
        public const string CommandAndControl = "Command and Control";
        public const string Exfiltration = "Exfiltration";
        public const string Impact = "Impact";
    }

    public static class Techniques
    {
        public const string ValidAccounts = "T1078";
        public const string BruteForce = "T1110";
        public const string PasswordSpraying = "T1110.003";
        public const string KerberosTickets = "T1558";
        public const string KerberosTGT = "T1558.001";
        public const string KerberosService = "T1558.003";
        public const string PassTheHash = "T1550.002";
        public const string RemoteServices = "T1021";
        public const string RdpLateral = "T1021.001";
        public const string SmbWindows = "T1021.002";
        public const string WinRM = "T1021.006";
        public const string CreateAccount = "T1136";
        public const string LocalAccount = "T1136.001";
        public const string DomainAccount = "T1136.002";
        public const string ProcessCreation = "T1059";
        public const string PowerShell = "T1059.001";
        public const string WindowsCmd = "T1059.003";
        public const string WmiExecution = "T1047";
        public const string ScheduledTask = "T1053.005";
        public const string ServiceCreation = "T1543.003";
        public const string OsCredentialDumping = "T1003";
        public const string LsassMemory = "T1003.001";
        public const string EventLogClearing = "T1070.001";
        public const string TimestampModification = "T1070.006";
        public const string DisableDefenses = "T1562";
        public const string ImpairDefenses = "T1562.001";
        public const string DataFromLocalSystem = "T1005";
        public const string RemovableMedia = "T1025";
        public const string Exfiltration = "T1041";
        public const string BitlockerModification = "T1486";
        public const string InhibitSystemRecovery = "T1490";
        public const string NetworkShare = "T1039";
        public const string NetworkShareAccess = "T1135";
        public const string FileAndDirectoryDiscovery = "T1083";
        public const string AccountDiscovery = "T1087";
        public const string SystemServiceDiscovery = "T1007";
        public const string QueryRegistry = "T1012";
        public const string LOLBins = "T1218";
        public const string BypassUac = "T1548.002";
        public const string WebShell = "T1505.003";
        public const string Ransomware = "T1486";
        public const string FirewallModification = "T1562.004";
        public const string WindowsEventLogging = "T1562.002";
        public const string BootOrLogonAutostart = "T1547";
        public const string Beaconing = "T1071";
        public const string ApplicationProtocol = "T1071.001";
    }

    public static readonly Dictionary<int, (string Tactic, string Technique, string TechniqueId, string Description)> EventIdMappings
        = new()
    {
        // Authentication events
        [4624] = (Tactics.LateralMovement, "Valid Accounts - Logon", Techniques.ValidAccounts, "Successful logon - track lateral movement patterns"),
        [4625] = (Tactics.CredentialAccess, "Brute Force", Techniques.BruteForce, "Failed logon - potential brute force or credential stuffing"),
        [4634] = (Tactics.LateralMovement, "Valid Accounts - Logoff", Techniques.ValidAccounts, "Account logoff event"),
        [4647] = (Tactics.LateralMovement, "Valid Accounts - User Initiated Logoff", Techniques.ValidAccounts, "User initiated logoff"),
        [4648] = (Tactics.LateralMovement, "Valid Accounts - Explicit Credentials", Techniques.ValidAccounts, "Logon using explicit credentials - RunAs or token impersonation"),
        [4672] = (Tactics.PrivilegeEscalation, "Valid Accounts - Privileged Logon", Techniques.ValidAccounts, "Special privileges assigned to new logon - admin access"),
        [4768] = (Tactics.CredentialAccess, "Kerberos TGT Request", Techniques.KerberosTGT, "Kerberos TGT requested - potential AS-REP Roasting or recon"),
        [4769] = (Tactics.CredentialAccess, "Kerberos Service Ticket", Techniques.KerberosService, "Kerberos service ticket requested - potential Kerberoasting"),
        [4771] = (Tactics.CredentialAccess, "Kerberos Pre-Auth Failure", Techniques.BruteForce, "Kerberos pre-authentication failed - brute force indicator"),
        [4776] = (Tactics.CredentialAccess, "NTLM Authentication", Techniques.PassTheHash, "Credential validation attempt - NTLM hash attack possible"),

        // Account management
        [4720] = (Tactics.Persistence, "Create Account - Local", Techniques.LocalAccount, "New user account created"),
        [4722] = (Tactics.Persistence, "Account Management", Techniques.CreateAccount, "User account enabled"),
        [4725] = (Tactics.DefenseEvasion, "Account Management", Techniques.CreateAccount, "User account disabled"),
        [4726] = (Tactics.Impact, "Account Management", Techniques.CreateAccount, "User account deleted - possible evidence destruction"),
        [4728] = (Tactics.Persistence, "Account Management - Group", Techniques.LocalAccount, "Member added to global security group"),
        [4729] = (Tactics.DefenseEvasion, "Account Management - Group", Techniques.LocalAccount, "Member removed from global security group"),
        [4732] = (Tactics.PrivilegeEscalation, "Account Management - Local Group", Techniques.LocalAccount, "Member added to local security group - potential privilege escalation"),
        [4733] = (Tactics.DefenseEvasion, "Account Management - Local Group", Techniques.LocalAccount, "Member removed from local security group"),
        [4738] = (Tactics.Persistence, "Account Management - Modification", Techniques.LocalAccount, "User account modified"),

        // Process events
        [4688] = (Tactics.Execution, "Process Creation", Techniques.ProcessCreation, "New process created - monitor for LOLBins and malicious execution"),
        [4689] = (Tactics.Execution, "Process Termination", Techniques.ProcessCreation, "Process terminated"),

        // PowerShell
        [400]  = (Tactics.Execution, "PowerShell Engine Started", Techniques.PowerShell, "PowerShell engine started - script block logging"),
        [403]  = (Tactics.Execution, "PowerShell Engine Stopped", Techniques.PowerShell, "PowerShell engine stopped"),
        [4103] = (Tactics.Execution, "PowerShell Module Logging", Techniques.PowerShell, "PowerShell module execution logged"),
        [4104] = (Tactics.Execution, "PowerShell Script Block", Techniques.PowerShell, "PowerShell script block executed - AMSI bypass or obfuscation possible"),
        [4105] = (Tactics.Execution, "PowerShell Script Block Start", Techniques.PowerShell, "PowerShell script block started"),
        [4106] = (Tactics.Execution, "PowerShell Script Block Stop", Techniques.PowerShell, "PowerShell script block stopped"),

        // Defender
        [1116] = (Tactics.Impact, "Malware Detection", Techniques.ImpairDefenses, "Defender detected malware"),
        [1117] = (Tactics.Impact, "Malware Action", Techniques.ImpairDefenses, "Defender took action on malware"),
        [5001] = (Tactics.DefenseEvasion, "Defender Disabled", Techniques.DisableDefenses, "Real-time protection disabled - potential defense evasion"),
        [5004] = (Tactics.DefenseEvasion, "Defender Config Changed", Techniques.DisableDefenses, "Defender configuration changed"),
        [5010] = (Tactics.DefenseEvasion, "Defender Disabled", Techniques.DisableDefenses, "Antivirus disabled"),
        [5012] = (Tactics.DefenseEvasion, "Defender Disabled", Techniques.DisableDefenses, "Antivirus scanning disabled"),

        // Services
        [4697] = (Tactics.Persistence, "Service Creation", Techniques.ServiceCreation, "New service installed - common persistence mechanism"),
        [7045] = (Tactics.Persistence, "Service Creation", Techniques.ServiceCreation, "New service installed in system"),
        [7036] = (Tactics.Execution, "Service State Change", Techniques.ServiceCreation, "Service state changed"),

        // Scheduled Tasks
        [4698] = (Tactics.Persistence, "Scheduled Task Created", Techniques.ScheduledTask, "Scheduled task created - persistence or lateral movement"),
        [4699] = (Tactics.Persistence, "Scheduled Task Deleted", Techniques.ScheduledTask, "Scheduled task deleted - evidence removal"),
        [4700] = (Tactics.Execution, "Scheduled Task Enabled", Techniques.ScheduledTask, "Scheduled task enabled"),
        [4701] = (Tactics.Execution, "Scheduled Task Disabled", Techniques.ScheduledTask, "Scheduled task disabled"),
        [4702] = (Tactics.Persistence, "Scheduled Task Modified", Techniques.ScheduledTask, "Scheduled task updated"),

        // RDP
        [1149] = (Tactics.LateralMovement, "RDP Connection", Techniques.RdpLateral, "Remote Desktop connection authenticated"),
        [21]   = (Tactics.LateralMovement, "RDP Session Logon", Techniques.RdpLateral, "Remote Desktop logon succeeded"),
        [24]   = (Tactics.LateralMovement, "RDP Session Disconnect", Techniques.RdpLateral, "Remote Desktop session disconnected"),
        [25]   = (Tactics.LateralMovement, "RDP Session Reconnect", Techniques.RdpLateral, "Remote Desktop session reconnected"),
        [39]   = (Tactics.LateralMovement, "RDP Session Active", Techniques.RdpLateral, "Remote Desktop session active"),
        [40]   = (Tactics.LateralMovement, "RDP Session Disconnect", Techniques.RdpLateral, "Remote Desktop session disconnected by another"),

        // USB
        [6416] = (Tactics.Collection, "Removable Media", Techniques.RemovableMedia, "New external device recognized - potential data exfiltration vector"),
        [4663] = (Tactics.Collection, "File Access", Techniques.DataFromLocalSystem, "Attempt to access object - file/folder access audit"),

        // WMI
        [5857] = (Tactics.Execution, "WMI Activity", Techniques.WmiExecution, "WMI activity detected"),
        [5858] = (Tactics.Execution, "WMI Error", Techniques.WmiExecution, "WMI operation error"),
        [5859] = (Tactics.Execution, "WMI Filter", Techniques.WmiExecution, "WMI filter registered - persistence via WMI subscription"),
        [5860] = (Tactics.Execution, "WMI Consumer", Techniques.WmiExecution, "WMI consumer registered"),
        [5861] = (Tactics.Persistence, "WMI Subscription", Techniques.WmiExecution, "WMI subscription created - high confidence persistence mechanism"),

        // File access
        [4656] = (Tactics.Collection, "File Object Access", Techniques.DataFromLocalSystem, "Handle to object opened - file access"),
        [4658] = (Tactics.Collection, "File Object Handle Closed", Techniques.DataFromLocalSystem, "Handle to object closed"),

        // Firewall
        [5152] = (Tactics.DefenseEvasion, "Firewall Block", Techniques.FirewallModification, "Windows Filtering Platform blocked a packet"),
        [5156] = (Tactics.CommandAndControl, "Firewall Allow", Techniques.NetworkShare, "Connection allowed - monitor for beaconing"),
        [5157] = (Tactics.DefenseEvasion, "Firewall Connection Blocked", Techniques.FirewallModification, "Connection blocked by Windows Filtering Platform"),

        // Event tampering
        [1102] = (Tactics.DefenseEvasion, "Audit Log Cleared", Techniques.EventLogClearing, "Security audit log was cleared - CRITICAL: evidence destruction"),
        [104]  = (Tactics.DefenseEvasion, "Event Log Cleared", Techniques.EventLogClearing, "System log cleared - evidence destruction"),
        [6008] = (Tactics.Impact, "Unexpected Shutdown", "T1529", "System unexpectedly shut down"),
        [7031] = (Tactics.Impact, "Service Crash", "T1499", "Service terminated unexpectedly"),
        [7034] = (Tactics.Impact, "Service Crash", "T1499", "Service exited unexpectedly"),

        // Shares
        [5140] = (Tactics.LateralMovement, "Network Share Access", Techniques.NetworkShareAccess, "Network share object was accessed"),
        [5145] = (Tactics.Collection, "Network Share File Access", Techniques.NetworkShareAccess, "Network share object access checked"),

        // Patching
        [19]   = (Tactics.DefenseEvasion, "Windows Update", "T1562", "Update service update began installation"),
        [20]   = (Tactics.DefenseEvasion, "Windows Update", "T1562", "Update service update installation completed"),
        [43]   = (Tactics.DefenseEvasion, "Windows Update Start", "T1562", "Update service install started"),

        // BitLocker
        [24577] = (Tactics.Impact, "BitLocker Encryption", Techniques.BitlockerModification, "BitLocker volume encryption started"),
        [24588] = (Tactics.Impact, "BitLocker Recovery", Techniques.InhibitSystemRecovery, "BitLocker recovery key accessed"),
        [24620] = (Tactics.Impact, "BitLocker Status", Techniques.BitlockerModification, "BitLocker volume status changed"),
    };
}
