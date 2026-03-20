using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Cryptography.KeyDerivation;

namespace JwtStore.Core.SharedContext.ValueObjects
{
    public class Password : ValueObject
    {
        private const string Valid = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()_+-=,.?;:'\"[]{}|\\";
        private const string Special = "!@#$%^&*()[]{};";
        public string Hash { get; } = string.Empty;
        public string ResetCode { get; } = Guid.NewGuid().ToString("N").Substring(0, 8).ToUpper();

        private static string Generate(
                    short length = 16,
                    bool includeSpecialChars = true,
                    bool upperCase = false
        )
        {
            var chars = includeSpecialChars ? (Valid + Special) : Valid;
            var startRandom = upperCase ? 26 : 0;
            var index = 0;
            var res = new char[length];
            var random = new Random();

            while (index < length)
                res[index++] = chars[random.Next(startRandom, chars.Length)];

            return new string(res);
        }
    
    private static string Hashing(
        string password,
        short saltSize = 16,
        short keySize = 32,
        int iterations = 10000,
        char splitChar = '.'
    )
        {
            if(string.IsNullOrEmpty(password))
                throw new ArgumentException("Password cannot be null or empty.");

            password += Configuration.Secrets.PasswordSaltKey;

        // Gerar salt aleatório
            byte[] salt = new byte[saltSize];
            using (var rng = RandomNumberGenerator.Create())
                rng.GetBytes(salt);

            // Gerar hash usando PBKDF2
            var key = Convert.ToBase64String(
                KeyDerivation.Pbkdf2(
                    password: password,
                    salt: salt,
                    prf: KeyDerivationPrf.HMACSHA256,
                    iterationCount: iterations,
                    numBytesRequested: keySize
                )
            );
            var saltBase64 = Convert.ToBase64String(salt);
            return $"{iterations}{splitChar}{saltBase64}{splitChar}{key}";

        }
    
    private static bool Verify(
        string hash,
        string password,
        short keysize  = 32,
        int iterations = 10000,
        char splitChar = '.'
    )
    {
        password += Configuration.Secrets.PasswordSaltKey;
        
        var parts = hash.Split(splitChar, 3);
        if(parts.Length != 3)
            return false;

        var hashIterations = Convert.ToInt32(parts[0]);
        var salt = Convert.FromBase64String(parts[1]);
        var key = Convert.FromBase64String(parts[2]);

        if(hashIterations != iterations)
            return false;

        using var algorithm = new Rfc2898DeriveBytes(password, salt, iterations, HashAlgorithmName.SHA256);
        
        var keyToCheck = algorithm.GetBytes(keySize);
        return keyToCheck.SequenceEqual(key);
    }
    
    }
}