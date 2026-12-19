using Beskar.Audit.Contracts.Attributes;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("shape.default.literals", Template = "Defaults {Label}")]
[AuditTemplate("de", "Standards {Label}")]
public readonly partial record struct DefaultLiteralsEvent(
   string Label,
   string? NullableText = null,
   bool Flag = true,
   char Symbol = '\'',
   float FloatNaN = float.NaN,
   float FloatPosInf = float.PositiveInfinity,
   float FloatNegInf = float.NegativeInfinity,
   float FloatFinite = 1.5f,
   double DoubleNaN = double.NaN,
   double DoublePosInf = double.PositiveInfinity,
   double DoubleNegInf = double.NegativeInfinity,
   double DoubleFinite = 2.25d,
   decimal Price = 19.95m,
   long BigSigned = -9_000_000_000L,
   ulong BigUnsigned = 18_000_000_000_000_000_000UL,
   uint UnsignedCount = 42U,
   UlongBackedEnum EnumVal = UlongBackedEnum.BeyondInt64Max,
   string EscapedText = "line1\n\"quoted\"\\end");
