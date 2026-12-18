using System.Runtime.CompilerServices;

namespace Beskar.Audit.Generator.Helpers.Memory;

internal static class SequenceArrayCollectionBuilder
{
   [MethodImpl(MethodImplOptions.AggressiveInlining)]
   public static SequenceArray<T> Create<T>(ReadOnlySpan<T> values)
      => new(values);
}
