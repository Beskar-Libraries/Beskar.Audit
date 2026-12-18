using System.Buffers;
using System.Text.Json;

namespace Beskar.Audit.Recording;

internal sealed class AuditJsonBufferState : IDisposable
{
   private const int DefaultCapacity = 256;
   private const int MaxRetainedCapacity = 64 * 1024;

   public ArrayBufferWriter<byte> Buffer { get; }

   public Utf8JsonWriter Writer { get; }

   public AuditJsonBufferState()
   {
      Buffer = new ArrayBufferWriter<byte>(DefaultCapacity);
      Writer = new Utf8JsonWriter(Buffer);
   }

   public bool TryReset()
   {
      if (Buffer.Capacity > MaxRetainedCapacity)
      {
         Writer.Dispose();
         return false;
      }

      Buffer.ResetWrittenCount();
      Writer.Reset(Buffer);
      return true;
   }

   public void Dispose()
      => Writer.Dispose();
}
