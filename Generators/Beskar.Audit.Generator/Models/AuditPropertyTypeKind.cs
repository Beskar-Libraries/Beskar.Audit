namespace Beskar.Audit.Generator.Models;

internal enum AuditPropertyTypeKind : byte
{
   String = 0,
   Bool = 1,
   Int32 = 2,
   Int64 = 3,
   Int16 = 4,
   Byte = 5,
   SByte = 6,
   UInt16 = 7,
   UInt32 = 8,
   UInt64 = 9,
   Double = 10,
   Float = 11,
   Decimal = 12,
   Char = 13,
   Guid = 14,
   DateTime = 15,
   DateTimeOffset = 16,
   TimeSpan = 17,
   DateOnly = 18,
   TimeOnly = 19,
   Enum = 20,
   ParsableString = 21,
   Array = 22,
   List = 23,
   HashSet = 24,
   StringDictionary = 25,
   NestedObject = 26,
   OtherToString = 27
}
