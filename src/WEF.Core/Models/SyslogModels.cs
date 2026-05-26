using System.ComponentModel.DataAnnotations;
using WEF.Core.Enums;

namespace WEF.Core.Models;

public class SyslogRule
{
    public long Id { get; set; }

    public SyslogSubsystem SubsystemType { get; set; }

    [Required, MaxLength(256)]
    public string Name { get; set; } = string.Empty;

    [MaxLength(512)]
    public string? Description { get; set; }

    // Comma or newline-separated keywords to match in the syslog message body.
    // RequireAllKeywords controls AND (true) vs OR (false) logic.
    public string Keywords { get; set; } = string.Empty;

    public bool RequireAllKeywords { get; set; } = false;

    // Content prepended to every output file (e.g. SIEM metadata header).
    [MaxLength(2048)]
    public string? FileContentPrefix { get; set; }

    // Directory where output files are written. Supports UNC paths.
    [Required, MaxLength(1024)]
    public string OutputPath { get; set; } = string.Empty;

    // Prefix for the output filename, e.g. "DLP_ALERT". Defaults to subsystem name.
    [MaxLength(128)]
    public string? FileNamePrefix { get; set; }

    public bool IsEnabled { get; set; } = true;

    // Lower number = evaluated first.
    public int Priority { get; set; } = 100;

    // When true, other rules continue to be evaluated after this one matches.
    public bool ContinueMatching { get; set; } = false;

    [MaxLength(128)]
    public string? CreatedBy { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;

    public int MatchCount { get; set; }
    public DateTimeOffset? LastMatchAt { get; set; }
}

public class SyslogEntry
{
    public long Id { get; set; }

    public SyslogSubsystem SubsystemType { get; set; }

    [MaxLength(64)]
    public string SourceIp { get; set; } = string.Empty;

    public int SourcePort { get; set; }

    public DateTimeOffset ReceivedAt { get; set; } = DateTimeOffset.UtcNow;

    public int? SyslogFacility { get; set; }
    public int? SyslogSeverityLevel { get; set; }

    [MaxLength(256)]
    public string? Hostname { get; set; }

    [MaxLength(256)]
    public string? AppName { get; set; }

    [MaxLength(4096)]
    public string? Message { get; set; }

    [MaxLength(8192)]
    public string RawMessage { get; set; } = string.Empty;

    public long? MatchedRuleId { get; set; }
    public bool WasWrittenToFile { get; set; }

    [MaxLength(1024)]
    public string? OutputFilePath { get; set; }

    [MaxLength(512)]
    public string? ProcessingError { get; set; }
}
