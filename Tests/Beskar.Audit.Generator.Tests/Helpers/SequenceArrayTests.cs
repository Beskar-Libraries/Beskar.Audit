extern alias Generator;

using GenSequenceArrayInt = Generator::Beskar.Audit.Generator.Helpers.Memory.SequenceArray<int>;
using GenSequenceArrayNullableString = Generator::Beskar.Audit.Generator.Helpers.Memory.SequenceArray<string?>;
using GenSequenceArrayString = Generator::Beskar.Audit.Generator.Helpers.Memory.SequenceArray<string>;

namespace Beskar.Audit.Generator.Tests.Helpers;

public sealed class SequenceArrayTests
{
   [Test]
   public async Task EqualSequencesProduceIdenticalHashCodes()
   {
      var leftInts = new GenSequenceArrayInt([1, 2, 3, 4]);
      var rightInts = new GenSequenceArrayInt([1, 2, 3, 4]);

      var leftStrings = new GenSequenceArrayString(["guild", "member", "banned"]);
      var rightStrings = new GenSequenceArrayString(["guild", "member", "banned"]);

      await Assert.That(leftInts.Equals(rightInts)).IsTrue();
      await Assert.That(leftInts.GetHashCode()).IsEqualTo(rightInts.GetHashCode());
      await Assert.That(leftStrings.Equals(rightStrings)).IsTrue();
      await Assert.That(leftStrings.GetHashCode()).IsEqualTo(rightStrings.GetHashCode());
   }

   [Test]
   public async Task DefaultAndEmptySequencesProduceIdenticalHashCodes()
   {
      var defaultSeq = default(GenSequenceArrayString);
      var emptySeq = new GenSequenceArrayString([]);

      await Assert.That(defaultSeq.Equals(emptySeq)).IsTrue();
      await Assert.That(defaultSeq.GetHashCode()).IsEqualTo(emptySeq.GetHashCode());
   }

   [Test]
   public async Task DifferentOrderOrValuesProduceDistinctHashCodes()
   {
      var forward = new GenSequenceArrayInt([1, 2, 3]);
      var reversed = new GenSequenceArrayInt([3, 2, 1]);
      var shorter = new GenSequenceArrayInt([1, 2]);

      await Assert.That(forward.Equals(reversed)).IsFalse();
      await Assert.That(forward.GetHashCode()).IsNotEqualTo(reversed.GetHashCode());
      await Assert.That(forward.GetHashCode()).IsNotEqualTo(shorter.GetHashCode());
   }

   [Test]
   public async Task SequencesWithNullElementsHashDeterministicallyWithoutThrowing()
   {
      var first = new GenSequenceArrayNullableString(["a", null, "b"]);
      var second = new GenSequenceArrayNullableString(["a", null, "b"]);
      var shifted = new GenSequenceArrayNullableString([null, "a", "b"]);
      var withoutNull = new GenSequenceArrayNullableString(["a", "b"]);

      await Assert.That(first.Equals(second)).IsTrue();
      await Assert.That(first.GetHashCode()).IsEqualTo(second.GetHashCode());
      await Assert.That(first.GetHashCode()).IsNotEqualTo(shifted.GetHashCode());
      await Assert.That(first.GetHashCode()).IsNotEqualTo(withoutNull.GetHashCode());
   }

   [Test]
   public async Task ExtremeIntegerValuesOverflowUncheckedWithoutThrowing()
   {
      var first = new GenSequenceArrayInt([int.MaxValue, int.MinValue, int.MaxValue, -1, 0, int.MaxValue]);
      var second = new GenSequenceArrayInt([int.MaxValue, int.MinValue, int.MaxValue, -1, 0, int.MaxValue]);

      await Assert.That(first.GetHashCode()).IsEqualTo(second.GetHashCode());
   }

   [Test]
   public async Task SequenceArrayFunctionsAsHashSetAndDictionaryKey()
   {
      var set = new HashSet<GenSequenceArrayString>
      {
         new(["alpha", "beta"]),
         new(["alpha", "beta"]),
         new(["beta", "alpha"])
      };

      var map = new Dictionary<GenSequenceArrayInt, string>
      {
         [new([10, 20, 30])] = "matched"
      };

      await Assert.That(set.Count).IsEqualTo(2);
      await Assert.That(set.Contains(new GenSequenceArrayString(["alpha", "beta"]))).IsTrue();
      await Assert.That(map.TryGetValue(new GenSequenceArrayInt([10, 20, 30]), out var value)).IsTrue();
      await Assert.That(value).IsEqualTo("matched");
   }
}
