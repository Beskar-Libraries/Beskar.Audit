using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;

namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed class TestModelCacheKeyFactory : IModelCacheKeyFactory
{
   public object Create(DbContext context, bool designTime)
      => context is TestAuditDbContext auditContext
         ? (context.GetType(), auditContext.ModelCacheKey, designTime)
         : (context.GetType(), designTime);
}
