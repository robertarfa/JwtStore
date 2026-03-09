using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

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
    }
}