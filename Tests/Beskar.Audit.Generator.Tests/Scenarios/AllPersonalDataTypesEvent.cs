using Beskar.Audit.Contracts.Attributes;
using Beskar.Audit.Contracts.Primitives;

namespace Beskar.Audit.Generator.Tests.Scenarios;

[AuditEvent("pii.types.all")]
public sealed partial record AllPersonalDataTypesEvent(
   [property: AuditSubject] string SubjectKey,
   [property: AuditPersonalData] string PiiString,
   [property: AuditPersonalData] bool PiiBool,
   [property: AuditPersonalData] sbyte PiiSByte,
   [property: AuditPersonalData] byte PiiByte,
   [property: AuditPersonalData] short PiiShort,
   [property: AuditPersonalData] ushort PiiUShort,
   [property: AuditPersonalData] int PiiInt,
   [property: AuditPersonalData] uint PiiUInt,
   [property: AuditPersonalData] long PiiLong,
   [property: AuditPersonalData] ulong PiiULong,
   [property: AuditPersonalData] float PiiFloat,
   [property: AuditPersonalData] double PiiDouble,
   [property: AuditPersonalData] decimal PiiDecimal,
   [property: AuditPersonalData] char PiiChar,
   [property: AuditPersonalData] Guid PiiGuid,
   [property: AuditPersonalData] DateTime PiiDateTime,
   [property: AuditPersonalData] DateTimeOffset PiiDateTimeOffset,
   [property: AuditPersonalData] TimeSpan PiiTimeSpan,
   [property: AuditPersonalData] DateOnly PiiDateOnly,
   [property: AuditPersonalData] TimeOnly PiiTimeOnly,
   [property: AuditPersonalData] StandardPlainEnum PiiEnum,
   [property: AuditPersonalData] CustomTagId PiiTag,
   [property: AuditPersonalData] AuditRecordId PiiRecordId);
