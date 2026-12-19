using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditDiff("clr.primitives.diff")]
public sealed partial record AllPrimitivesDiffSnapshot(
   bool BoolVal,
   bool? NullableBool,
   sbyte SByteVal,
   byte ByteVal,
   short ShortVal,
   ushort UShortVal,
   int IntVal,
   uint UIntVal,
   long LongVal,
   ulong ULongVal,
   float FloatVal,
   double DoubleVal,
   decimal DecimalVal,
   char CharVal,
   Guid GuidVal,
   DateTime DateTimeVal,
   DateTimeOffset DateTimeOffsetVal,
   DateOnly DateOnlyVal,
   TimeOnly TimeOnlyVal,
   TimeSpan TimeSpanVal,
   StandardPlainEnum PlainEnumVal,
   AuditFlagOptions FlagsEnumVal,
   UlongBackedEnum UlongEnumVal,
   Uri? EndpointUri,
   byte[]? RawBytes,
   Version? SchemaVersion,
   AuditRecordId RecordIdVal,
   IReadOnlyDictionary<string, int>? ReadOnlyMetrics);
