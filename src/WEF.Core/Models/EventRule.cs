using System.ComponentModel.DataAnnotations;
using WEF.Core.Enums;

namespace WEF.Core.Models;

public class EventRule
{
    public long Id { get; set; }

    [Required, MaxLength(256)]
    public string Name { get; set; } = string.Empty;

    [MaxLength(2048)]
    public string? Description { get; set; }

    [MaxLength(4096)]
    public string? ThreatExplanation { get; set; }

    public int EventId { get; set; }

    [MaxLength(128)]
    public string LogSource { get; set; } = "Security";

    [MaxLength(256)]
    public string? ProviderName { get; set; }

    public Severity Severity { get; set; } = Severity.Medium;
    public ThreatCategory ThreatCategory { get; set; } = ThreatCategory.None;

    [MaxLength(64)]
    public string? MitreTactic { get; set; }

    [MaxLength(128)]
    public string? MitreTechnique { get; set; }

    [MaxLength(32)]
    public string? MitreTechniqueId { get; set; }

    [MaxLength(64)]
    public string? MitreSubTechniqueId { get; set; }

    public bool IsEnabled { get; set; } = true;
    public bool IsBuiltIn { get; set; }
    public bool GeneratesAlert { get; set; } = true;

    [MaxLength(512)]
    public string? IncludeFilter { get; set; }

    [MaxLength(512)]
    public string? ExcludeFilter { get; set; }

    [MaxLength(1024)]
    public string? RegexFilter { get; set; }

    public int? ThresholdCount { get; set; }
    public int? ThresholdWindowSeconds { get; set; }

    [MaxLength(4096)]
    public string? RecommendedAction { get; set; }

    [MaxLength(4096)]
    public string? AiInvestigationHints { get; set; }

    [MaxLength(4096)]
    public string? FalsePositiveCauses { get; set; }

    [MaxLength(4096)]
    public string? ThreatHuntingHints { get; set; }

    public double RiskScore { get; set; } = 5.0;

    public int SuppressionWindowSeconds { get; set; }

    [MaxLength(128)]
    public string? GroupName { get; set; }

    public bool RequiresCorrelation { get; set; }

    [MaxLength(512)]
    public string? CorrelationRule { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;

    [MaxLength(128)]
    public string? CreatedBy { get; set; }

    public int TotalMatches { get; set; }
    public DateTimeOffset? LastMatchedAt { get; set; }
}
