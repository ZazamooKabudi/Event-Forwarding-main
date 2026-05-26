using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace WEF.Data;

// Used only during design-time (dotnet ef migrations) — not loaded at runtime.
public class DesignTimeDbContextFactory : IDesignTimeDbContextFactory<ApplicationDbContext>
{
    public ApplicationDbContext CreateDbContext(string[] args)
    {
        var optionsBuilder = new DbContextOptionsBuilder<ApplicationDbContext>();
        // Design-time: use plain SQLite without encryption for migration generation
        optionsBuilder.UseSqlite("Data Source=design-time.db");
        return new ApplicationDbContext(optionsBuilder.Options);
    }
}
