namespace Beskar.Audit.EntityFrameworkCore.Security;

internal readonly record struct EfCoreCachedSubjectKey(
   byte[] Key,
   DateTimeOffset ExpiresAtUtc);
