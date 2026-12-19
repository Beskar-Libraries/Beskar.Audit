namespace Beskar.Audit.Generator.Tests.Scenarios;

public enum UlongBackedEnum : ulong
{
   Zero = 0UL,
   Small = 42UL,
   BeyondInt64Max = 10_000_000_000_000_000_000UL
}
