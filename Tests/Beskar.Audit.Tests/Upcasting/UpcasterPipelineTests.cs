using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Tests.Helpers;
using Beskar.Audit.Upcasting;

namespace Beskar.Audit.Tests.Upcasting;

public sealed class UpcasterPipelineTests
{
   [Test]
   public async Task MultiHopUpcastingTransformsLegacyPayloadsAndValidatesVersions()
   {
      var pipeline = new AuditUpcasterPipeline()
         .Register("core.member.updated", 1, 2, static json =>
         {
            var text = Encoding.UTF8.GetString(json).Replace("\"msg\"", "\"note\"", StringComparison.Ordinal);
            return Encoding.UTF8.GetBytes(text);
         })
         .Register("core.member.updated", 2, 3, static json =>
         {
            var text = Encoding.UTF8.GetString(json).Replace("}", ",\"guildId\":\"g-upcast\"}", StringComparison.Ordinal);
            return Encoding.UTF8.GetBytes(text);
         });

      await Assert.That(pipeline.Count).IsEqualTo(2);

      var v1Record = new AuditRecord
      {
         Id = AuditRecordId.NewId(),
         OccurredAtUtc = new DateTimeOffset(2026, 3, 1, 0, 0, 0, TimeSpan.Zero),
         EventCode = "core.member.updated",
         EventVersion = 1,
         Category = "core",
         Severity = AuditSeverity.Notice,
         PayloadJson = "{\"actorId\":\"u1\",\"targetId\":\"u2\",\"msg\":\"migrated\"}"
      };

      await Assert.That(v1Record.TryReadPayload<SampleCoreEvent>(out var migrated, upcasters: pipeline)).IsTrue();
      await Assert.That(migrated.GuildId).IsEqualTo("g-upcast");
      await Assert.That(migrated.Note).IsEqualTo("migrated");

      var unchanged = pipeline.Upcast("core.member.updated", 3, 3, "{\"x\":1}"u8.ToArray());
      await Assert.That(Encoding.UTF8.GetString(unchanged.Span)).IsEqualTo("{\"x\":1}");

      var missingHop = pipeline.Upcast("unknown.event", 1, 3, "{\"x\":1}"u8.ToArray());
      await Assert.That(Encoding.UTF8.GetString(missingHop.Span)).IsEqualTo("{\"x\":1}");

      await Assert.That(() => pipeline.Register("x", 2, 2, static b => b.ToArray())).Throws<ArgumentException>();
   }
}
