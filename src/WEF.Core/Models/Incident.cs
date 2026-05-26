using System.ComponentModel.DataAnnotations;
using WEF.Core.Enums;

namespace WEF.Core.Models;

public class Incident
{
    public long Id { get; set; }

    [Required, MaxLength(512)]
    public string Title { get; set; } = string.Empty;

    [MaxLength(8192)]
    public string? Description { get; set; }

    public Severity Severity { get; set; } = Severity.High;
    public IncidentStatus Status { get; set; } = IncidentStatus.Open;
    public ThreatCategory ThreatCategory { get; set; } = ThreatCategory.None;

    [MaxLength(256)]
    public string? AffectedSystems { get; set; }

    [MaxLength(256)]
    public string? AffectedUsers { get; set; }

    public string? Timeline { get; set; }
    public string? AiSummary { get; set; }
    public string? AiRootCause { get; set; }
    public string? AiImpactAssessment { get; set; }
    public string? AiRecommendedActions { get; set; }
    public string? InvestigationNotes { get; set; }
    public string? RemediationSteps { get; set; }

    [MaxLength(64)]
    public string? MitreTactic { get; set; }

    [MaxLength(128)]
    public string? MitreTechnique { get; set; }

    public double RiskScore { get; set; }

    [MaxLength(128)]
    public string? AssignedTo { get; set; }

    [MaxLength(128)]
    public string? CreatedBy { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? ContainedAt { get; set; }
    public DateTimeOffset? ClosedAt { get; set; }

    public ICollection<Alert> Alerts { get; set; } = new List<Alert>();
    public ICollection<IncidentComment> Comments { get; set; } = new List<IncidentComment>();
}

public class IncidentComment
{
    public long Id { get; set; }
    public long IncidentId { get; set; }
    public Incident? Incident { get; set; }

    [Required, MaxLength(128)]
    public string AuthorUsername { get; set; } = string.Empty;

    [Required]
    public string Content { get; set; } = string.Empty;

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}
