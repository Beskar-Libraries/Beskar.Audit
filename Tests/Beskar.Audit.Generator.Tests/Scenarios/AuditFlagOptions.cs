namespace Beskar.Audit.Generator.Tests.Scenarios;

[Flags]
public enum AuditFlagOptions
{
   None = 0,
   Read = 1,
   Write = 2,
   Admin = 4
}
