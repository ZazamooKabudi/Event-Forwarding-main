using Microsoft.Extensions.Logging;
using System.DirectoryServices;
using System.DirectoryServices.AccountManagement;
using WEF.Core.Enums;
using WEF.Core.Interfaces;
using WEF.Core.Models;

namespace WEF.ActiveDirectory;

public class ActiveDirectoryService : IActiveDirectoryService
{
    private readonly ILogger<ActiveDirectoryService> _logger;

    public ActiveDirectoryService(ILogger<ActiveDirectoryService> logger)
    {
        _logger = logger;
    }

    public async Task<IEnumerable<Computer>> DiscoverComputersAsync(
        DomainConfiguration domain,
        CancellationToken cancellationToken)
    {
        return await Task.Run(() => DiscoverComputers(domain), cancellationToken);
    }

    private List<Computer> DiscoverComputers(DomainConfiguration domain)
    {
        var computers = new List<Computer>();

        try
        {
            var ldapPath = BuildLdapPath(domain);
            _logger.LogInformation("Starting AD computer discovery from {LdapPath}", ldapPath);

            using var entry = CreateDirectoryEntry(domain, ldapPath);
            using var searcher = new DirectorySearcher(entry)
            {
                Filter = "(&(objectCategory=computer)(objectClass=computer))",
                PageSize = 1000,
                SizeLimit = 0,
                SearchScope = SearchScope.Subtree,
                Tombstone = false
            };

            // Load required properties
            searcher.PropertiesToLoad.AddRange(new[]
            {
                "cn", "dNSHostName", "operatingSystem", "operatingSystemVersion",
                "distinguishedName", "lastLogonTimestamp", "whenCreated",
                "userAccountControl", "description", "ms-Mcs-AdmPwd"
            });

            // Apply OU filter if specified
            if (!string.IsNullOrWhiteSpace(domain.OuFilter))
                entry.Path = $"LDAP://{domain.LdapServer}/{domain.OuFilter},{domain.LdapBaseDn}";

            using var results = searcher.FindAll();

            foreach (SearchResult result in results)
            {
                try
                {
                    var computer = MapSearchResult(result, domain.DomainName);
                    if (computer != null)
                        computers.Add(computer);
                }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "Failed to map AD computer object");
                }
            }

            _logger.LogInformation("Discovered {Count} computers from domain {Domain}",
                computers.Count, domain.DomainName);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error discovering computers from domain {Domain}", domain.DomainName);
            throw;
        }

        return computers;
    }

    private static Computer? MapSearchResult(SearchResult result, string domainName)
    {
        var name = GetStringProperty(result, "cn");
        if (string.IsNullOrEmpty(name)) return null;

        var dn = GetStringProperty(result, "distinguishedName");
        var ou = ExtractOu(dn);
        var dns = GetStringProperty(result, "dNSHostName");
        var os = GetStringProperty(result, "operatingSystem");
        var osVersion = GetStringProperty(result, "operatingSystemVersion");
        var lastLogon = GetDateTimeProperty(result, "lastLogonTimestamp");
        var uac = GetIntProperty(result, "userAccountControl");

        // UAC bit 0x0002 = ACCOUNTDISABLE
        var isDisabled = (uac & 0x0002) != 0;

        return new Computer
        {
            Hostname = name,
            Fqdn = dns,
            Domain = domainName,
            DistinguishedName = dn,
            OrganizationalUnit = ou,
            OperatingSystem = os,
            OsVersion = osVersion,
            LastSeenAt = lastLogon,
            IsActive = !isDisabled,
            IsManaged = true,
            IsAdDiscovered = true,
            CollectionState = CollectionState.NotStarted,
            Status = ComputerStatus.Unknown,
            AddedBy = "AD-DISCOVERY"
        };
    }

    public async Task<bool> TestConnectionAsync(DomainConfiguration domain)
    {
        return await Task.Run(() =>
        {
            try
            {
                var ldapPath = BuildLdapPath(domain);
                using var entry = CreateDirectoryEntry(domain, ldapPath);
                // Force a bind by accessing a property
                _ = entry.Guid;
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "AD connection test failed for domain {Domain}", domain.DomainName);
                return false;
            }
        });
    }

    public async Task SyncInventoryAsync(CancellationToken cancellationToken)
    {
        // Implemented by the calling service using DiscoverComputersAsync
        await Task.CompletedTask;
    }

    private static DirectoryEntry CreateDirectoryEntry(DomainConfiguration domain, string ldapPath)
    {
        if (!string.IsNullOrEmpty(domain.ServiceAccountUsername) &&
            !string.IsNullOrEmpty(domain.ServiceAccountPasswordHash))
        {
            return new DirectoryEntry(
                ldapPath,
                domain.ServiceAccountUsername,
                Data.CredentialEncryption.Decrypt(domain.ServiceAccountPasswordHash),
                domain.UseSsl
                    ? AuthenticationTypes.SecureSocketsLayer | AuthenticationTypes.Secure
                    : AuthenticationTypes.Secure);
        }

        return new DirectoryEntry(ldapPath);
    }

    private static string BuildLdapPath(DomainConfiguration domain)
    {
        var server = string.IsNullOrEmpty(domain.LdapServer) ? domain.DomainName : domain.LdapServer;
        var port = domain.UseSsl ? 636 : domain.LdapPort;
        var baseDn = string.IsNullOrEmpty(domain.LdapBaseDn)
            ? DomainToBaseDn(domain.DomainName)
            : domain.LdapBaseDn;

        return $"LDAP://{server}:{port}/{baseDn}";
    }

    private static string DomainToBaseDn(string domain)
    {
        var parts = domain.Split('.', StringSplitOptions.RemoveEmptyEntries);
        return string.Join(",", parts.Select(p => $"DC={p}"));
    }

    private static string ExtractOu(string? dn)
    {
        if (string.IsNullOrEmpty(dn)) return string.Empty;
        var parts = dn.Split(',');
        var ouParts = parts.Where(p => p.TrimStart().StartsWith("OU=", StringComparison.OrdinalIgnoreCase));
        return string.Join(" > ", ouParts.Select(p => p.Trim()[3..]));
    }

    private static string GetStringProperty(SearchResult result, string property)
    {
        try
        {
            return result.Properties[property].Count > 0
                ? result.Properties[property][0]?.ToString() ?? string.Empty
                : string.Empty;
        }
        catch { return string.Empty; }
    }

    private static int GetIntProperty(SearchResult result, string property)
    {
        try
        {
            return result.Properties[property].Count > 0
                ? Convert.ToInt32(result.Properties[property][0])
                : 0;
        }
        catch { return 0; }
    }

    private static DateTimeOffset? GetDateTimeProperty(SearchResult result, string property)
    {
        try
        {
            if (result.Properties[property].Count == 0) return null;
            var value = result.Properties[property][0];
            if (value is long ticks && ticks > 0)
                return DateTimeOffset.FromFileTime(ticks);
            return null;
        }
        catch { return null; }
    }

    public async Task<IEnumerable<string>> GetAllDomainControllersAsync(DomainConfiguration domain)
    {
        return await Task.Run(() =>
        {
            var dcs = new List<string>();
            try
            {
                var ldapPath = BuildLdapPath(domain);
                using var entry = CreateDirectoryEntry(domain, ldapPath);
                using var searcher = new DirectorySearcher(entry)
                {
                    Filter = "(&(objectCategory=computer)(userAccountControl:1.2.840.113549.1.9.3:=8192))",
                    PageSize = 100
                };
                searcher.PropertiesToLoad.Add("dNSHostName");

                using var results = searcher.FindAll();
                foreach (SearchResult result in results)
                    dcs.Add(GetStringProperty(result, "dNSHostName"));
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to enumerate domain controllers");
            }
            return (IEnumerable<string>)dcs;
        });
    }

    public async Task<bool> IsComputerActiveAsync(DomainConfiguration domain, string hostname)
    {
        return await Task.Run(() =>
        {
            try
            {
                var ldapPath = BuildLdapPath(domain);
                using var entry = CreateDirectoryEntry(domain, ldapPath);
                using var searcher = new DirectorySearcher(entry)
                {
                    Filter = $"(&(objectCategory=computer)(cn={EscapeLdap(hostname)}))"
                };
                searcher.PropertiesToLoad.AddRange(new[] { "userAccountControl", "lastLogonTimestamp" });

                var result = searcher.FindOne();
                if (result == null) return false;

                var uac = GetIntProperty(result, "userAccountControl");
                return (uac & 0x0002) == 0; // Not disabled
            }
            catch
            {
                return false;
            }
        });
    }

    private static string EscapeLdap(string value)
        => value.Replace("\\", "\\5c").Replace("*", "\\2a")
                .Replace("(", "\\28").Replace(")", "\\29")
                .Replace("\0", "\\00");
}
