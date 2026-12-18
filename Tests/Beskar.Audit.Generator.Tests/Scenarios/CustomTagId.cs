using System.Diagnostics.CodeAnalysis;

namespace Beskar.Audit.Generator.Tests.Scenarios;

public readonly record struct CustomTagId(string Value) : IParsable<CustomTagId>
{
   public static CustomTagId Parse(string s, IFormatProvider? provider)
   {
      ArgumentNullException.ThrowIfNull(s);
      return new CustomTagId(s);
   }

   public static bool TryParse([NotNullWhen(true)] string? s, IFormatProvider? provider, out CustomTagId result)
   {
      if (string.IsNullOrEmpty(s))
      {
         result = default;
         return false;
      }

      result = new CustomTagId(s);
      return true;
   }

   public override string ToString()
      => Value;
}
