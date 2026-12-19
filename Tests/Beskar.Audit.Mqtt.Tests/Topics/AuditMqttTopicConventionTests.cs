using System.Text;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Mqtt.Topics;

namespace Beskar.Audit.Mqtt.Tests.Topics;

public sealed class AuditMqttTopicConventionTests
{
   [Test]
   public async Task PercentSignIsEscapedToPreventCollisionWithEncodedSlash()
   {
      var convention = AuditMqttTopicConvention.Default;
      var literalPercent = MqttTestHarness.CreateRecord(scopeType: "tenant", scopeId: "a%2Fb");
      var literalSlash = MqttTestHarness.CreateRecord(scopeType: "tenant", scopeId: "a/b");

      var percentTopic = convention.FormatTopic(literalPercent);
      var slashTopic = convention.FormatTopic(literalSlash);

      await Assert.That(percentTopic).IsEqualTo("beskar/audit/tenant/a%252Fb/moderation/guild.member.banned");
      await Assert.That(slashTopic).IsEqualTo("beskar/audit/tenant/a%2Fb/moderation/guild.member.banned");
      await Assert.That(percentTopic).IsNotEqualTo(slashTopic);
   }

   [Test]
   public async Task BuildScopeFilterEscapesWildcardAndInjectionCharacters()
   {
      var convention = new AuditMqttTopicConvention("prod/audit");
      var filter = convention.BuildScopeFilter("org+1/2#3%4\0", "id+a/b#c%d\0");

      await Assert.That(filter).IsEqualTo("prod/audit/org%2B1%2F2%233%254%00/id%2Ba%2Fb%23c%25d%00/#");
   }

   [Test]
   public async Task BuildScopeFilterWithStructEscapesWildcardAndHandlesUntypedScope()
   {
      var convention = new AuditMqttTopicConvention("prod/audit");
      var untypedFilter = convention.BuildScopeFilter(new AuditScopeKey(null, "s+1#2/3%4\0"));

      await Assert.That(untypedFilter).IsEqualTo("prod/audit/global/s%2B1%232%2F3%254%00/#");
   }

   [Test]
   public async Task BuildScopeTypeFilterEscapesInjectionCharsAndGuardsNullOrWhitespace()
   {
      var convention = new AuditMqttTopicConvention("prod/audit");
      var filter = convention.BuildScopeTypeFilter("t+1#2/3%4\0");

      await Assert.That(filter).IsEqualTo("prod/audit/t%2B1%232%2F3%254%00/+/#");
      await Assert.That(() => convention.BuildScopeTypeFilter(null!)).Throws<ArgumentException>();
      await Assert.That(() => convention.BuildScopeTypeFilter("")).Throws<ArgumentException>();
      await Assert.That(() => convention.BuildScopeTypeFilter("   ")).Throws<ArgumentException>();
   }

   [Test]
   public async Task BuildCategoryFilterEscapesInjectionCharsAndGuardsNullOrWhitespace()
   {
      var convention = new AuditMqttTopicConvention("prod/audit");
      var filter = convention.BuildCategoryFilter("cat+1#2/3%4\0");

      await Assert.That(filter).IsEqualTo("prod/audit/+/+/cat%2B1%232%2F3%254%00/#");
      await Assert.That(() => convention.BuildCategoryFilter(null!)).Throws<ArgumentException>();
      await Assert.That(() => convention.BuildCategoryFilter("")).Throws<ArgumentException>();
      await Assert.That(() => convention.BuildCategoryFilter("   ")).Throws<ArgumentException>();
   }

   [Test]
   public async Task BuildEventCodeFilterEscapesInjectionCharsAndGuardsNullOrWhitespace()
   {
      var convention = new AuditMqttTopicConvention("prod/audit");
      var filter = convention.BuildEventCodeFilter("ev+1#2/3%4\0");

      await Assert.That(filter).IsEqualTo("prod/audit/+/+/+/ev%2B1%232%2F3%254%00");
      await Assert.That(() => convention.BuildEventCodeFilter(null!)).Throws<ArgumentException>();
      await Assert.That(() => convention.BuildEventCodeFilter("")).Throws<ArgumentException>();
      await Assert.That(() => convention.BuildEventCodeFilter("   ")).Throws<ArgumentException>();
   }

   [Test]
   public async Task ConstructorRejectsPrefixContainingNulCharacterAndWhitespacePrefixes()
   {
      await Assert.That(() => new AuditMqttTopicConvention("beskar/audit\0x")).Throws<ArgumentException>();
      await Assert.That(() => new AuditMqttTopicConvention(null!)).Throws<ArgumentException>();
      await Assert.That(() => new AuditMqttTopicConvention("")).Throws<ArgumentException>();
      await Assert.That(() => new AuditMqttTopicConvention("   \t  ")).Throws<ArgumentException>();
   }

   [Test]
   public async Task ConstructorRejectsWhitespacePrefixWrappedInSlashes()
   {
      await Assert.That(() => new AuditMqttTopicConvention("/   /")).Throws<ArgumentException>();
      await Assert.That(() => new AuditMqttTopicConvention("/\t/")).Throws<ArgumentException>();
   }

   [Test]
   public async Task FormatTopicUsesFallbacksForBlankCategoryAndEventCodeAndTrimsSegments()
   {
      var convention = AuditMqttTopicConvention.Default;
      var record = new AuditRecord
      {
         Id = AuditRecordId.NewId(MqttTestHarness.FixedUtc),
         OccurredAtUtc = MqttTestHarness.FixedUtc,
         EventCode = "   ",
         EventVersion = 1,
         Category = "   ",
         Severity = AuditSeverity.Info,
         ScopeType = "  guild  ",
         ScopeId = "  g-1  "
      };

      var topic = convention.FormatTopic(record);

      await Assert.That(topic).IsEqualTo("beskar/audit/guild/g-1/default/_");
   }

   [Test]
   public async Task FormatTopicAndFormatTopicUtf8GuardNullRecord()
   {
      var convention = AuditMqttTopicConvention.Default;

      await Assert.That(() => convention.FormatTopic(null!)).Throws<ArgumentNullException>();
      await Assert.That(() => convention.FormatTopicUtf8(null!)).Throws<ArgumentNullException>();
   }

   [Test]
   public async Task FormatTopicUtf8HandlesPooledPathExceeding384Bytes()
   {
      var convention = AuditMqttTopicConvention.Default;
      var longScopeId = new string('s', 220);
      var longEventCode = new string('e', 220);
      var record = MqttTestHarness.CreateRecord(scopeId: longScopeId, eventCode: longEventCode);

      var expected = convention.FormatTopic(record);
      var utf8 = convention.FormatTopicUtf8(record);

      await Assert.That(utf8.Length).IsGreaterThan(384);
      await Assert.That(Encoding.UTF8.GetString(utf8)).IsEqualTo(expected);
   }

   [Test]
   public async Task FormatTopicUtf8HandlesMultiByteUtf8SegmentsAccurately()
   {
      var convention = new AuditMqttTopicConvention("監査/audit");
      var record = MqttTestHarness.CreateRecord(
         scopeType: "組織",
         scopeId: "guild-🛡️-αβγ",
         category: "セキュリティ",
         eventCode: "認証.成功");

      var expected = convention.FormatTopic(record);
      var utf8 = convention.FormatTopicUtf8(record);

      await Assert.That(expected).IsEqualTo("監査/audit/組織/guild-🛡️-αβγ/セキュリティ/認証.成功");
      await Assert.That(Encoding.UTF8.GetString(utf8)).IsEqualTo(expected);
   }

   [Test]
   public async Task BatchTopicUtf8MatchesBatchTopicEncoding()
   {
      var convention = new AuditMqttTopicConvention("/edge/audit/");

      await Assert.That(convention.BatchTopic).IsEqualTo("edge/audit/batch");
      await Assert.That(Encoding.UTF8.GetString(convention.BatchTopicUtf8.Span)).IsEqualTo("edge/audit/batch");
   }
}
