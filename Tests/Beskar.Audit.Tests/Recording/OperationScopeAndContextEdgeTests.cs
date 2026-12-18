using Beskar.Audit.Recording;
using Beskar.Audit.Sinks.Memory;
using Beskar.Audit.Tests.Helpers;

namespace Beskar.Audit.Tests.Recording;

public sealed class OperationScopeAndContextEdgeTests
{
   [Test]
   public async Task NestedOperationSummaryRetainsChildOperationIdWithoutAmbientEnricher()
   {
      var clock = new SteppingTimeProvider();
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions
         {
            TimeProvider = clock
         });

      await using var outer = recorder.BeginOperation("outer.op", "guild", "g-1", "u-1");
      await using var inner = recorder.BeginOperation("inner.op", "guild", "g-1", "u-1");

      await inner.CompleteAsync();
      await outer.CompleteAsync();

      await Assert.That(inner.SummaryRecord).IsNotNull();
      await Assert.That(inner.SummaryRecord!.OperationId).IsEqualTo(inner.OperationId);
      await Assert.That(outer.SummaryRecord).IsNotNull();
      await Assert.That(outer.SummaryRecord!.OperationId).IsEqualTo(outer.OperationId);
   }

   [Test]
   public async Task OperationScopeDurationUsesInjectedTimeProvider()
   {
      var clock = new SteppingTimeProvider();
      var sink = new InMemoryAuditSink();
      var recorder = new AuditRecorder(
         sink,
         new AuditRecorderOptions
         {
            TimeProvider = clock
         });

      await using var op = recorder.BeginOperation("timed.work", "guild", "g-1", "u-1");
      clock.Advance(TimeSpan.FromSeconds(5));

      var summary = await op.CompleteAsync();

      await Assert.That(summary.Duration).IsGreaterThanOrEqualTo(TimeSpan.FromSeconds(5));
   }
}
