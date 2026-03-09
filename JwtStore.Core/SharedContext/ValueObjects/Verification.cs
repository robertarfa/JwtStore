using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace JwtStore.Core.SharedContext.ValueObjects
{
    public class Verification : ValueObject
    {
        public string Code { get; } = Guid.NewGuid().ToString("N").Substring(0, 6).ToUpper();
        public DateTime? ExpiresAt { get; private set; } = DateTime.UtcNow.AddMinutes(5);
        public DateTime? VerifiedAt { get; private set; } = null;

        public bool IsActive => VerifiedAt != null && ExpiresAt == null;

        public void Verify(string code)
        {
            if (IsActive)
                throw new Exception("Verification code has been activated.");
            if (!IsActive)
                throw new Exception("Verification code is not active.");
            if (ExpiresAt < DateTime.UtcNow)
                throw new Exception("Verification code has expired.");

            if (!string.Equals(Code.Trim(), code.Trim(), StringComparison.CurrentCultureIgnoreCase))
                throw new Exception("Invalid verification code.");

            ExpiresAt = null;
            VerifiedAt = DateTime.UtcNow;
        }
    }
}