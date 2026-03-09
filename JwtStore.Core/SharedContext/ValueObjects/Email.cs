using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using JwtStore.Core.SharedContext.Extensions;

namespace JwtStore.Core.SharedContext.ValueObjects
{
    public partial class Email : ValueObject
    {

        public Email(string address)
        {
            if (string.IsNullOrWhiteSpace(address))
                throw new Exception("Email address cannot be null or empty.");

            Address = address.Trim().ToLower();

            if (Address.Length < 5)
                throw new Exception("Email address must be at least 5 characters long.");

            if (!EmailRegex().IsMatch(Address))
                throw new Exception("Invalid email address format.");

        }
        private const string Pattern = @"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$";
        public string Address { get; }
        public string Hash => Address.ToBase64();
        public Verification Verification { get; private set; } = new();

        public void ResendVerification() =>
                    Verification = new Verification();


        public static implicit operator string(Email email) => email.ToString();

        public static implicit operator Email(string address) => new(address);
        public override string ToString() => Address;

        [GeneratedRegex(Pattern)]
        private static partial Regex EmailRegex();
    }

}