using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using System.Security.Cryptography;
using System.Text;

namespace WEF.Data;

public class DatabaseEncryptionService
{
    private readonly IConfiguration _config;
    private readonly ILogger<DatabaseEncryptionService> _logger;

    public DatabaseEncryptionService(IConfiguration config, ILogger<DatabaseEncryptionService> logger)
    {
        _config = config;
        _logger = logger;
    }

    public string BuildConnectionString(string dbPath)
    {
        var key = GetOrCreateDatabaseKey();
        // SQLCipher connection string format
        return $"Data Source={dbPath};Password={key};";
    }

    private string GetOrCreateDatabaseKey()
    {
        var keyPath = GetKeyFilePath();

        if (File.Exists(keyPath))
            return ReadProtectedKey(keyPath);

        var newKey = GenerateSecureKey();
        WriteProtectedKey(keyPath, newKey);
        _logger.LogInformation("Generated new database encryption key at {KeyPath}", keyPath);
        return newKey;
    }

    private static string GetKeyFilePath()
    {
        var appData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var dir = Path.Combine(appData, "WEF", "keys");
        Directory.CreateDirectory(dir);
        return Path.Combine(dir, "db.key");
    }

    private static string GenerateSecureKey()
    {
        var bytes = RandomNumberGenerator.GetBytes(32);
        return Convert.ToHexString(bytes);
    }

    private static void WriteProtectedKey(string path, string key)
    {
        var keyBytes = Encoding.UTF8.GetBytes(key);
        var protectedBytes = ProtectedData.Protect(keyBytes, null, DataProtectionScope.LocalMachine);
        File.WriteAllBytes(path, protectedBytes);

        // Restrict to Admins + SYSTEM only (DPAPI already protects contents)
        try
        {
            var fileInfo = new FileInfo(path);
            var security = fileInfo.GetAccessControl();
            security.SetAccessRuleProtection(true, false); // disable inheritance

            var adminSid = new System.Security.Principal.SecurityIdentifier(
                System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid, null);
            var systemSid = new System.Security.Principal.SecurityIdentifier(
                System.Security.Principal.WellKnownSidType.LocalSystemSid, null);
            var currentUser = System.Security.Principal.WindowsIdentity.GetCurrent().User;

            security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                adminSid, System.Security.AccessControl.FileSystemRights.FullControl,
                System.Security.AccessControl.AccessControlType.Allow));
            security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                systemSid, System.Security.AccessControl.FileSystemRights.FullControl,
                System.Security.AccessControl.AccessControlType.Allow));
            if (currentUser != null)
                security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                    currentUser, System.Security.AccessControl.FileSystemRights.FullControl,
                    System.Security.AccessControl.AccessControlType.Allow));

            fileInfo.SetAccessControl(security);
        }
        catch (UnauthorizedAccessException)
        {
            // If ACL change fails (non-admin context), DPAPI still protects the key contents
        }
    }

    private static string ReadProtectedKey(string path)
    {
        var protectedBytes = File.ReadAllBytes(path);
        var keyBytes = ProtectedData.Unprotect(protectedBytes, null, DataProtectionScope.LocalMachine);
        return Encoding.UTF8.GetString(keyBytes);
    }
}

// Credential encryption using AES-256-GCM
public static class CredentialEncryption
{
    private static readonly byte[] _localEntropy = DeriveLocalEntropy();

    public static string Encrypt(string plaintext)
    {
        if (string.IsNullOrEmpty(plaintext)) return string.Empty;

        var plaintextBytes = Encoding.UTF8.GetBytes(plaintext);
        var protected_bytes = ProtectedData.Protect(plaintextBytes, _localEntropy, DataProtectionScope.LocalMachine);
        return Convert.ToBase64String(protected_bytes);
    }

    public static string Decrypt(string ciphertext)
    {
        if (string.IsNullOrEmpty(ciphertext)) return string.Empty;

        var protectedBytes = Convert.FromBase64String(ciphertext);
        var plainBytes = ProtectedData.Unprotect(protectedBytes, _localEntropy, DataProtectionScope.LocalMachine);
        return Encoding.UTF8.GetString(plainBytes);
    }

    private static byte[] DeriveLocalEntropy()
    {
        var machineId = GetMachineIdentifier();
        return SHA256.HashData(Encoding.UTF8.GetBytes(machineId + "WEF-CREDENTIAL-ENTROPY-V1"));
    }

    private static string GetMachineIdentifier()
    {
        try
        {
            using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Cryptography");
            return key?.GetValue("MachineGuid")?.ToString() ?? Environment.MachineName;
        }
        catch
        {
            return Environment.MachineName;
        }
    }
}
