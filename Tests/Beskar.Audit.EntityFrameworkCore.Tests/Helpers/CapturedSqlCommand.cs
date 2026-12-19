namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public sealed record CapturedSqlCommand(
   string CommandText,
   int CommandTimeout,
   int ParameterCount,
   IReadOnlyList<string> ParameterNames);
