using System.Buffers;

namespace Beskar.Audit.Mqtt.Tests.Helpers;

internal sealed class ByteSequenceSegment : ReadOnlySequenceSegment<byte>
{
   public ByteSequenceSegment(ReadOnlyMemory<byte> memory)
   {
      Memory = memory;
   }

   public ByteSequenceSegment Append(ReadOnlyMemory<byte> memory)
   {
      var next = new ByteSequenceSegment(memory)
      {
         RunningIndex = RunningIndex + Memory.Length
      };

      Next = next;

      return next;
   }

   public static ReadOnlySequence<byte> CreateChunked(ReadOnlyMemory<byte> data, int chunkSize)
   {
      if (data.Length <= chunkSize)
      {
         return new ReadOnlySequence<byte>(data);
      }

      var first = new ByteSequenceSegment(data[..chunkSize]);
      var current = first;
      var offset = chunkSize;

      while (offset < data.Length)
      {
         var length = Math.Min(chunkSize, data.Length - offset);
         current = current.Append(data.Slice(offset, length));
         offset += length;
      }

      return new ReadOnlySequence<byte>(first, 0, current, current.Memory.Length);
   }
}
