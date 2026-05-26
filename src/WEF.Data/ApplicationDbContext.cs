using Microsoft.EntityFrameworkCore;
using WEF.Core.Models;

namespace WEF.Data;

public class ApplicationDbContext : DbContext
{
    public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options) : base(options) { }

    public DbSet<Computer> Computers => Set<Computer>();
    public DbSet<WindowsEvent> WindowsEvents => Set<WindowsEvent>();
    public DbSet<EventRule> EventRules => Set<EventRule>();
    public DbSet<Alert> Alerts => Set<Alert>();
    public DbSet<AlertComment> AlertComments => Set<AlertComment>();
    public DbSet<Incident> Incidents => Set<Incident>();
    public DbSet<IncidentComment> IncidentComments => Set<IncidentComment>();
    public DbSet<ApplicationUser> Users => Set<ApplicationUser>();
    public DbSet<UserSession> UserSessions => Set<UserSession>();
    public DbSet<AuditLog> AuditLogs => Set<AuditLog>();
    public DbSet<SystemConfiguration> SystemConfigurations => Set<SystemConfiguration>();
    public DbSet<DomainConfiguration> DomainConfigurations => Set<DomainConfiguration>();
    public DbSet<CollectionCredential> CollectionCredentials => Set<CollectionCredential>();
    public DbSet<SyslogRule> SyslogRules => Set<SyslogRule>();
    public DbSet<SyslogEntry> SyslogEntries => Set<SyslogEntry>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<Computer>(e =>
        {
            e.HasIndex(c => c.Hostname);
            e.HasIndex(c => c.IpAddress);
            e.HasIndex(c => c.Domain);
            e.HasIndex(c => c.Status);
            e.HasIndex(c => c.CollectionState);
            e.HasIndex(c => c.RiskScore);
            e.HasIndex(c => c.LastSuccessfulCollectionAt);
        });

        modelBuilder.Entity<WindowsEvent>(e =>
        {
            e.HasIndex(we => we.EventId);
            e.HasIndex(we => we.TimeCreated);
            e.HasIndex(we => we.ComputerId);
            e.HasIndex(we => we.Severity);
            e.HasIndex(we => we.ThreatCategory);
            e.HasIndex(we => we.IsAnalyzed);
            e.HasIndex(we => we.IsAlerting);
            e.HasIndex(we => we.IsSuppressed);
            e.HasIndex(we => we.SubjectUserName);
            e.HasIndex(we => we.TargetUserName);
            e.HasIndex(we => we.MitreTechniqueId);
            e.HasIndex(we => new { we.ComputerId, we.EventId, we.TimeCreated });
            e.HasIndex(we => we.DeduplicationHash);
            e.HasIndex(we => new { we.ComputerId, we.RecordId }).IsUnique();

            e.HasOne(we => we.Computer)
             .WithMany()
             .HasForeignKey(we => we.ComputerId)
             .OnDelete(DeleteBehavior.Cascade);

            e.HasOne(we => we.Alert)
             .WithMany(a => a.Events)
             .HasForeignKey(we => we.AlertId)
             .OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<Alert>(e =>
        {
            e.HasIndex(a => a.Status);
            e.HasIndex(a => a.Severity);
            e.HasIndex(a => a.ComputerId);
            e.HasIndex(a => a.CreatedAt);
            e.HasIndex(a => a.ThreatCategory);
            e.HasIndex(a => a.AssignedTo);

            e.HasOne(a => a.Computer)
             .WithMany()
             .HasForeignKey(a => a.ComputerId)
             .OnDelete(DeleteBehavior.Cascade);

            e.HasOne(a => a.Incident)
             .WithMany(i => i.Alerts)
             .HasForeignKey(a => a.IncidentId)
             .OnDelete(DeleteBehavior.SetNull);
        });

        modelBuilder.Entity<AlertComment>(e =>
        {
            e.HasOne(c => c.Alert)
             .WithMany(a => a.Comments)
             .HasForeignKey(c => c.AlertId)
             .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<IncidentComment>(e =>
        {
            e.HasOne(c => c.Incident)
             .WithMany(i => i.Comments)
             .HasForeignKey(c => c.IncidentId)
             .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<ApplicationUser>(e =>
        {
            e.HasIndex(u => u.Username).IsUnique();
            e.HasIndex(u => u.Email);
            e.HasIndex(u => u.Role);
        });

        modelBuilder.Entity<UserSession>(e =>
        {
            e.HasIndex(s => s.SessionToken).IsUnique();
            e.HasIndex(s => s.UserId);
            e.HasIndex(s => s.ExpiresAt);

            e.HasOne(s => s.User)
             .WithMany()
             .HasForeignKey(s => s.UserId)
             .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<AuditLog>(e =>
        {
            e.HasIndex(a => a.Timestamp);
            e.HasIndex(a => a.Username);
            e.HasIndex(a => a.Action);
        });

        modelBuilder.Entity<SystemConfiguration>(e =>
        {
            e.HasIndex(c => c.Key).IsUnique();
        });

        modelBuilder.Entity<EventRule>(e =>
        {
            e.HasIndex(r => r.EventId);
            e.HasIndex(r => r.IsEnabled);
            e.HasIndex(r => r.Severity);
            e.HasIndex(r => r.GroupName);
        });

        modelBuilder.Entity<CollectionCredential>(e =>
        {
            e.HasIndex(c => c.Alias).IsUnique();
        });

        modelBuilder.Entity<SyslogRule>(e =>
        {
            e.HasIndex(r => r.SubsystemType);
            e.HasIndex(r => r.IsEnabled);
            e.HasIndex(r => r.Priority);
        });

        modelBuilder.Entity<SyslogEntry>(e =>
        {
            e.HasIndex(s => s.SubsystemType);
            e.HasIndex(s => s.ReceivedAt);
            e.HasIndex(s => s.SourceIp);
            e.HasIndex(s => s.MatchedRuleId);
            e.HasIndex(s => s.WasWrittenToFile);
        });

        // SQLite does not support DateTimeOffset in ORDER BY / comparisons.
        // Store all DateTimeOffset values as UTC ticks (long / INTEGER).
        var dtoConverter = new Microsoft.EntityFrameworkCore.Storage.ValueConversion.ValueConverter<DateTimeOffset, long>(
            v => v.ToUniversalTime().Ticks,
            v => new DateTimeOffset(v, TimeSpan.Zero));

        var dtoNullConverter = new Microsoft.EntityFrameworkCore.Storage.ValueConversion.ValueConverter<DateTimeOffset?, long?>(
            v => v == null ? (long?)null : v.Value.ToUniversalTime().Ticks,
            v => v == null ? (DateTimeOffset?)null : new DateTimeOffset(v.Value, TimeSpan.Zero));

        foreach (var entityType in modelBuilder.Model.GetEntityTypes())
        {
            foreach (var property in entityType.GetProperties())
            {
                if (property.ClrType == typeof(DateTimeOffset))
                    property.SetValueConverter(dtoConverter);
                else if (property.ClrType == typeof(DateTimeOffset?))
                    property.SetValueConverter(dtoNullConverter);
            }
        }
    }

    public override Task<int> SaveChangesAsync(CancellationToken cancellationToken = default)
    {
        UpdateTimestamps();
        return base.SaveChangesAsync(cancellationToken);
    }

    public override int SaveChanges()
    {
        UpdateTimestamps();
        return base.SaveChanges();
    }

    private void UpdateTimestamps()
    {
        var entries = ChangeTracker.Entries()
            .Where(e => e.State is EntityState.Added or EntityState.Modified);

        foreach (var entry in entries)
        {
            if (entry.Entity is Computer c && entry.State == EntityState.Modified)
                c.UpdatedAt = DateTimeOffset.UtcNow;
            else if (entry.Entity is ApplicationUser u && entry.State == EntityState.Modified)
                u.UpdatedAt = DateTimeOffset.UtcNow;
            else if (entry.Entity is EventRule r && entry.State == EntityState.Modified)
                r.UpdatedAt = DateTimeOffset.UtcNow;
            else if (entry.Entity is Alert a && entry.State == EntityState.Modified)
                a.UpdatedAt = DateTimeOffset.UtcNow;
            else if (entry.Entity is Incident i && entry.State == EntityState.Modified)
                i.UpdatedAt = DateTimeOffset.UtcNow;
        }
    }
}
