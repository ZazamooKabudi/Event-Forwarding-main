using WEF.Core.Enums;
using WEF.Core.Models;

namespace WEF.Core.Interfaces;

public interface IEventCollectionService
{
    Task StartAsync(CancellationToken cancellationToken);
    Task StopAsync(CancellationToken cancellationToken);
    Task CollectFromComputerAsync(long computerId, CancellationToken cancellationToken);
    Task<CollectionResult> CollectEventsAsync(Computer computer, CancellationToken cancellationToken);
    bool IsRunning { get; }
}

public interface IAIAnalysisService
{
    Task<AIAnalysisResult> AnalyzeEventAsync(WindowsEvent evt, EventRule? rule, CancellationToken cancellationToken);
    Task<CorrelationResult> CorrelateEventsAsync(IEnumerable<WindowsEvent> events, CancellationToken cancellationToken);
    Task<ThreatDetectionResult> DetectThreatsAsync(long computerId, TimeSpan window, CancellationToken cancellationToken);
}

public interface IComputerService
{
    Task<IEnumerable<Computer>> GetAllAsync();
    Task<Computer?> GetByIdAsync(long id);
    Task<Computer> AddAsync(Computer computer);
    Task<Computer> UpdateAsync(Computer computer);
    Task DeleteAsync(long id);
    Task<PingResult> PingAsync(long computerId);
    Task RefreshStatusAsync(long computerId);
    Task BulkImportAsync(IEnumerable<Computer> computers);
}

public interface IActiveDirectoryService
{
    Task<IEnumerable<Computer>> DiscoverComputersAsync(DomainConfiguration domain, CancellationToken cancellationToken);
    Task<bool> TestConnectionAsync(DomainConfiguration domain);
    Task SyncInventoryAsync(CancellationToken cancellationToken);
}

public interface IAlertService
{
    Task<Alert> CreateAlertAsync(Alert alert);
    Task<Alert?> GetByIdAsync(long id);
    Task<IEnumerable<Alert>> GetRecentAsync(int count = 100);
    Task AcknowledgeAsync(long id, string username);
    Task ResolveAsync(long id, string username, string? notes);
    Task<IEnumerable<Alert>> GetByComputerAsync(long computerId);
    Task SuppressAsync(long id, string username, string reason);
}

public interface IAuditService
{
    Task LogAsync(AuditAction action, string? username, string? details = null,
        string? resourceType = null, string? resourceId = null,
        string? ipAddress = null, bool success = true, string? errorMessage = null);
}

public record CollectionResult(
    bool Success,
    int EventsCollected,
    int EventsSkipped,
    long LastRecordId,
    string? Error = null,
    TimeSpan? Duration = null);

public record PingResult(
    PingStatus Status,
    double? LatencyMs,
    bool WinRmAvailable,
    bool WmiAvailable,
    string? Error = null);

public record AIAnalysisResult(
    string EventMeaning,
    string WhatTriggeredIt,
    bool PotentiallyMalicious,
    string[] PossibleAttackTechniques,
    string[] FalsePositiveCauses,
    string[] InvestigationSteps,
    string[] RemediationSteps,
    Severity SeverityLevel,
    double ConfidenceScore,
    string[] ThreatHuntingRecommendations,
    ThreatCategory ThreatCategory,
    string? MitreTactic = null,
    string? MitreTechnique = null,
    string? MitreTechniqueId = null);

public record CorrelationResult(
    bool SuspiciousChainDetected,
    string[] DetectedPatterns,
    ThreatCategory[] ThreatCategories,
    double RiskScore,
    string? Summary = null);

public record ThreatDetectionResult(
    IEnumerable<ThreatIndicator> Indicators,
    double OverallRiskScore,
    string? Summary = null);

public record ThreatIndicator(
    ThreatCategory Category,
    string Description,
    double Confidence,
    string[] RelatedEventIds,
    string? MitreTechnique = null);
