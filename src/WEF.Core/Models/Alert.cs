using System.ComponentModel.DataAnnotations;
using WEF.Core.Enums;

namespace WEF.Core.Models;

public class Alert
{
    public long Id { get; set; }

    [Required, MaxLength(512)]
    public string Title { get; set; } = string.Empty;

    [MaxLength(4096)]
    public string? Description { get; set; }

    public Severity Severity { get; set; } = Severity.Medium;
    public AlertStatus Status { get; set; } = AlertStatus.New;
    public ThreatCategory ThreatCategory { get; set; } = ThreatCategory.None;

    public long ComputerId { get; set; }
    public Computer? Computer { get; set; }

    public long? EventRuleId { get; set; }
    public EventRule? EventRule { get; set; }

    public long? IncidentId { get; set; }
    public Incident? Incident { get; set; }

    [MaxLength(64)]
    public string? MitreTactic { get; set; }

    [MaxLength(128)]
    public string? MitreTechnique { get; set; }

    [MaxLength(32)]
    public string? MitreTechniqueId { get; set; }

    [MaxLength(256)]
    public string? SubjectUser { get; set; }

    [MaxLength(256)]
    public string? TargetUser { get; set; }

    [MaxLength(256)]
    public string? IpAddress { get; set; }

    public string? AiAnalysis { get; set; }
    public string? AiRecommendedActions { get; set; }
    public string? AiThreatHunting { get; set; }
    public double? AiConfidenceScore { get; set; }
    public double RiskScore { get; set; }

    public int RelatedEventCount { get; set; }

    public bool IsCorrelated { get; set; }

    [MaxLength(256)]
    public string? CorrelationId { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? AcknowledgedAt { get; set; }
    public DateTimeOffset? ResolvedAt { get; set; }

    [MaxLength(128)]
    public string? AssignedTo { get; set; }

    [MaxLength(128)]
    public string? AcknowledgedBy { get; set; }

    [MaxLength(128)]
    public string? ResolvedBy { get; set; }

    [MaxLength(2048)]
    public string? ResolutionNotes { get; set; }

    public ICollection<WindowsEvent> Events { get; set; } = new List<WindowsEvent>();
    public ICollection<AlertComment> Comments { get; set; } = new List<AlertComment>();
}

public class AlertComment
{
    public long Id { get; set; }
    public long AlertId { get; set; }
    public Alert? Alert { get; set; }

    [Required, MaxLength(128)]
    public string AuthorUsername { get; set; } = string.Empty;

    [Required]
    public string Content { get; set; } = string.Empty;

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}
