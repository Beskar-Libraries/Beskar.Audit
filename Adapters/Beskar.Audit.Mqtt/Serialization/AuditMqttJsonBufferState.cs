using System.Buffers;
using System.Text.Json;

namespace Beskar.Audit.Mqtt.Serialization;

internal sealed class AuditMqttJsonBufferState : IDisposable
{
   private const int DefaultCapacity = 1024;
   private const int MaxRetainedCapacity = 128 * 1024;

   public ArrayBufferWriter<byte> Buffer { get; }

   public Utf8JsonWriter Writer { get; }

   public AuditMqttJsonBufferState()
   {
      Buffer = new ArrayBufferWriter<byte>(DefaultCapacity);
      Writer = new Utf8JsonWriter(Buffer, new JsonWriterOptions { SkipValidation = true });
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
