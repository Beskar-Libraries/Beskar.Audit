using System.Globalization;
using System.Text;
using Beskar.Audit.Upcasting;

namespace Beskar.Audit.Tests.Upcasting;

public sealed class AuditUpcasterPipelineEdgeTests
{
   [Test]
   public async Task RegisterOverwritesDuplicateEventCodeAndFromVersion()
   {
      var pipeline = new AuditUpcasterPipeline();

      pipeline.Register("order.ev", 1, 2, static _ => "{\"source\":\"first\"}"u8.ToArray());
      pipeline.Register("order.ev", 1, 2, static _ => "{\"source\":\"second\"}"u8.ToArray());

      await Assert.That(pipeline.Count).IsEqualTo(1);

      var result = pipeline.Upcast("order.ev", 1, 2, "{\"source\":\"v1\"}"u8.ToArray());

      await Assert.That(Encoding.UTF8.GetString(result.Span)).IsEqualTo("{\"source\":\"second\"}");
   }

   [Test]
   public async Task UpcastStopsCleanlyAtBrokenVersionChainGap()
   {
      var pipeline = new AuditUpcasterPipeline();
      pipeline.Register("gap.ev", 1, 2, static _ => "{\"v\":2}"u8.ToArray());
      pipeline.Register("gap.ev", 3, 4, static _ => "{\"v\":4}"u8.ToArray());

      var result = pipeline.Upcast("gap.ev", 1, 4, "{\"v\":1}"u8.ToArray());

      await Assert.That(Encoding.UTF8.GetString(result.Span)).IsEqualTo("{\"v\":2}");
   }

   [Test]
   public async Task UpcastHandlesMultiVersionJumpAndDowngradeNoOp()
   {
      var pipeline = new AuditUpcasterPipeline();
      pipeline.Register("jump.ev", 1, 4, static _ => "{\"v\":4}"u8.ToArray());
      pipeline.Register("jump.ev", 4, 5, static _ => "{\"v\":5}"u8.ToArray());

      var jumped = pipeline.Upcast("jump.ev", 1, 5, "{\"v\":1}"u8.ToArray());
      await Assert.That(Encoding.UTF8.GetString(jumped.Span)).IsEqualTo("{\"v\":5}");

      var original = "{\"v\":5}"u8.ToArray();
      var downgraded = pipeline.Upcast("jump.ev", 5, 2, original);
      var sameVersion = pipeline.Upcast("jump.ev", 5, 5, original);

      await Assert.That(Encoding.UTF8.GetString(downgraded.Span)).IsEqualTo("{\"v\":5}");
      await Assert.That(Encoding.UTF8.GetString(sameVersion.Span)).IsEqualTo("{\"v\":5}");
   }

   [Test]
   public async Task UpcastEnforcesSixtyFourHopSafetyLimit()
   {
      var pipeline = new AuditUpcasterPipeline();

      for (var v = 1; v <= 80; v++)
      {
         var next = v + 1;
         pipeline.Register(
            "long.chain",
            v,
            next,
            _ => Encoding.UTF8.GetBytes(string.Create(CultureInfo.InvariantCulture, $"{{\"v\":{next}}}")));
      }

      var result = pipeline.Upcast("long.chain", 1, 80, "{\"v\":1}"u8.ToArray());

      await Assert.That(Encoding.UTF8.GetString(result.Span)).IsEqualTo("{\"v\":65}");
   }

   [Test]
   public async Task UpcastPropagatesThrowingUpcasterAndPassesThroughRawOutput()
   {
      var pipeline = new AuditUpcasterPipeline();
      pipeline.Register("throw.ev", 1, 2, static _ => throw new InvalidOperationException("transform failed"));
      pipeline.Register("corrupt.ev", 1, 2, static _ => "{not-json"u8.ToArray());

      await Assert.That(() => pipeline.Upcast("throw.ev", 1, 2, "{}"u8.ToArray()))
         .Throws<InvalidOperationException>();

      var corrupt = pipeline.Upcast("corrupt.ev", 1, 2, "{}"u8.ToArray());

      await Assert.That(Encoding.UTF8.GetString(corrupt.Span)).IsEqualTo("{not-json");
   }

   [Test]
   public async Task UpcastReturnsOriginalPayloadForUnregisteredEventCode()
   {
      var pipeline = new AuditUpcasterPipeline();
      var payload = "{\"original\":true}"u8.ToArray();

      var result = pipeline.Upcast("unknown.ev", 1, 3, payload);

      await Assert.That(Encoding.UTF8.GetString(result.Span)).IsEqualTo("{\"original\":true}");
   }

   [Test]
   public async Task RegisterAndDelegateUpcasterValidateArguments()
   {
      var pipeline = new AuditUpcasterPipeline();

      await Assert.That(() => pipeline.Register(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => new DelegateAuditEventUpcaster("   ", 1, 2, static b => b.ToArray())).Throws<ArgumentException>();
      await Assert.That(() => new DelegateAuditEventUpcaster("ev", 1, 2, null!)).Throws<ArgumentNullException>();
      await Assert.That(() => new DelegateAuditEventUpcaster("ev", 2, 2, static b => b.ToArray())).Throws<ArgumentException>();
      await Assert.That(() => new DelegateAuditEventUpcaster("ev", 3, 2, static b => b.ToArray())).Throws<ArgumentException>();
   }
}
