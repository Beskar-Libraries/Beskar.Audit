using Beskar.Memory.Code.EnumGenerator.Attributes;

namespace Beskar.Audit.Contracts.Enums;

/// <summary>
/// Backpressure behavior applied when a bounded audit sink buffer reaches capacity.
/// </summary>
[FastEnum]
public enum AuditOverflowPolicy : byte
{
   /// <summary>Asynchronously waits until buffer capacity becomes available.</summary>
   Wait = 0,

   /// <summary>Drops the oldest buffered record to admit the new record.</summary>
   DropOldest = 1,

   /// <summary>Drops the newest buffered record to admit the incoming record.</summary>
   DropNewest = 2,

   /// <summary>Drops the incoming record without enqueuing it.</summary>
   DropWrite = 3
}
