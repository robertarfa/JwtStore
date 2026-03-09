using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using JwtStore.Core.SharedContext.Entities;
using JwtStore.Core.SharedContext.ValueObjects;

namespace JwtStore.Core.AccountContext.Entities
{
    public class User : Entity
    {
        public string Name { get; private set; }
        public Email Email { get; private set; }
    }
}