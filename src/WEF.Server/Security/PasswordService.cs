using Isopoh.Cryptography.Argon2;

namespace WEF.Server.Security;

public class PasswordService
{
    public string HashPassword(string password)
    {
        if (string.IsNullOrEmpty(password))
            throw new ArgumentException("Password cannot be empty", nameof(password));

        var salt = new byte[16];
        System.Security.Cryptography.RandomNumberGenerator.Fill(salt);

        var config = new Argon2Config
        {
            Type = Argon2Type.DataIndependentAddressing,
            Version = Argon2Version.Nineteen,
            TimeCost = 4,
            MemoryCost = 65536,
            Lanes = 4,
            Threads = Math.Min(Environment.ProcessorCount, 4),
            Password = System.Text.Encoding.UTF8.GetBytes(password),
            Salt = salt,
            HashLength = 32
        };

        using var argon2 = new Argon2(config);
        using var hash = argon2.Hash();
        return config.EncodeString(hash.Buffer);
    }

    public bool VerifyPassword(string password, string hash)
    {
        if (string.IsNullOrEmpty(password) || string.IsNullOrEmpty(hash))
            return false;

        try
        {
            return Argon2.Verify(hash, System.Text.Encoding.UTF8.GetBytes(password));
        }
        catch
        {
            return false;
        }
    }

    public bool MeetsComplexityRequirements(string password)
    {
        if (password.Length < 8) return false;
        bool hasUpper = password.Any(char.IsUpper);
        bool hasLower = password.Any(char.IsLower);
        bool hasDigit = password.Any(char.IsDigit);
        bool hasSpecial = password.Any(c => !char.IsLetterOrDigit(c));
        return hasUpper && hasLower && (hasDigit || hasSpecial);
    }
}
