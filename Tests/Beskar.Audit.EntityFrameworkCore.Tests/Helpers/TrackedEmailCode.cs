namespace Beskar.Audit.EntityFrameworkCore.Tests.Helpers;

public readonly record struct TrackedEmailCode(string Value)
{
   public override string ToString()
      => Value;
}
