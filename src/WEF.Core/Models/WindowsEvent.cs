using System.ComponentModel.DataAnnotations;
using WEF.Core.Enums;

namespace WEF.Core.Models;

public class WindowsEvent
{
    public long Id { get; set; }

    public long ComputerId { get; set; }
    public Computer? Computer { get; set; }

    public int EventId { get; set; }

    [MaxLength(128)]
    public string LogName { get; set; } = string.Empty;

    [MaxLength(256)]
    public string? ProviderName { get; set; }

    public DateTimeOffset TimeCreated { get; set; }
    public DateTimeOffset CollectedAt { get; set; } = DateTimeOffset.UtcNow;

    [MaxLength(32)]
    public string? Level { get; set; }

    [MaxLength(128)]
    public string? Task { get; set; }

    [MaxLength(128)]
    public string? Opcode { get; set; }

    [MaxLength(128)]
    public string? Keywords { get; set; }

    [MaxLength(256)]
    public string? SubjectUserName { get; set; }

    [MaxLength(256)]
    public string? SubjectDomainName { get; set; }

    [MaxLength(256)]
    public string? TargetUserName { get; set; }

    [MaxLength(256)]
    public string? TargetDomainName { get; set; }

    [MaxLength(64)]
    public string? LogonType { get; set; }

    [MaxLength(512)]
    public string? ProcessName { get; set; }

    [MaxLength(512)]
    public string? CommandLine { get; set; }

    [MaxLength(256)]
    public string? IpAddress { get; set; }

    [MaxLength(64)]
    public string? WorkstationName { get; set; }

    public string? RawXml { get; set; }
    public string? ParsedData { get; set; }

    public long RecordId { get; set; }

    [MaxLength(64)]
    public string? ActivityId { get; set; }

    public Severity Severity { get; set; } = Severity.Informational;
    public bool IsAnalyzed { get; set; }
    public bool IsAlerting { get; set; }
    public bool IsDeduplicated { get; set; }
    public bool IsSuppressed { get; set; }

    public string? AiAnalysis { get; set; }
    public double? AiConfidenceScore { get; set; }
    public ThreatCategory ThreatCategory { get; set; } = ThreatCategory.None;

    [MaxLength(128)]
    public string? MitreTactic { get; set; }

    [MaxLength(256)]
    public string? MitreTechnique { get; set; }

    [MaxLength(32)]
    public string? MitreTechniqueId { get; set; }

    public string? DeduplicationHash { get; set; }
    public int DuplicateCount { get; set; }

    public long? AlertId { get; set; }
    public Alert? Alert { get; set; }

    public long? IncidentId { get; set; }
}
