namespace Beskar.Audit.Generator.Models;

internal enum AuditPropertyTypeKind : byte
{
   String = 0,
   Bool = 1,
   Int32 = 2,
   Int64 = 3,
   Int16 = 4,
   Byte = 5,
   UInt32 = 6,
   UInt64 = 7,
   Double = 8,
   Float = 9,
   Decimal = 10,
   Guid = 11,
   DateTime = 12,
   DateTimeOffset = 13,
   TimeSpan = 14,
   DateOnly = 15,
   TimeOnly = 16,
   Enum = 17,
   ParsableString = 18,
   Array = 19,
   List = 20,
   HashSet = 21,
   StringDictionary = 22,
   NestedObject = 23,
   OtherToString = 24
}
