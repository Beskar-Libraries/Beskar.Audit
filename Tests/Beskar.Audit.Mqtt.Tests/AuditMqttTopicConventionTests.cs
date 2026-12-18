using System.Text;
using Beskar.Audit.Contracts.Primitives;
using Beskar.Audit.Mqtt.Topics;

namespace Beskar.Audit.Mqtt.Tests;

public sealed class AuditMqttTopicConventionTests
{
   [Test]
   public async Task DefaultConventionFormatsScopedAndGlobalTopics()
   {
      var convention = AuditMqttTopicConvention.Default;
      var scoped = MqttTestHarness.CreateRecord(
         eventCode: "guild.member.banned",
         category: "moderation",
         scopeType: "guild",
         scopeId: "g-42");

      var global = MqttTestHarness.CreateRecord(
         eventCode: "system.started",
         category: "ops",
         scopeType: null,
         scopeId: null);

      var scopedTopic = convention.FormatTopic(scoped);
      var scopedTopicUtf8 = Encoding.UTF8.GetString(convention.FormatTopicUtf8(scoped));
      var globalTopic = convention.FormatTopic(global);

      await Assert.That(scopedTopic).IsEqualTo("beskar/audit/guild/g-42/moderation/guild.member.banned");
      await Assert.That(scopedTopicUtf8).IsEqualTo(scopedTopic);
      await Assert.That(globalTopic).IsEqualTo("beskar/audit/global/_/ops/system.started");
      await Assert.That(convention.BatchTopic).IsEqualTo("beskar/audit/batch");
   }

   [Test]
   public async Task TopicFormattingSanitizesWildcardsAndSlashes()
   {
      var convention = new AuditMqttTopicConvention("/custom/audit/");
      var record = MqttTestHarness.CreateRecord(
         eventCode: "a/b+c#d",
         category: "cat/1",
         scopeType: "tenant+x",
         scopeId: "t/1#2\0");

      var topic = convention.FormatTopic(record);

      await Assert.That(convention.TopicPrefix).IsEqualTo("custom/audit");
      await Assert.That(topic).IsEqualTo("custom/audit/tenant%2Bx/t%2F1%232%00/cat%2F1/a%2Fb%2Bc%23d");
   }

   [Test]
   public async Task FilterBuildersProduceExpectedWildcards()
   {
      var convention = new AuditMqttTopicConvention("prod/audit");

      await Assert.That(convention.BuildAllFilter()).IsEqualTo("prod/audit/#");
      await Assert.That(convention.BuildScopeFilter("guild", "g-42")).IsEqualTo("prod/audit/guild/g-42/#");
      await Assert.That(convention.BuildScopeFilter(AuditScopeKey.Global)).IsEqualTo("prod/audit/global/_/#");
      await Assert.That(convention.BuildScopeTypeFilter("guild")).IsEqualTo("prod/audit/guild/+/#");
      await Assert.That(convention.BuildCategoryFilter("security")).IsEqualTo("prod/audit/+/+/security/#");
      await Assert.That(convention.BuildEventCodeFilter("auth.login")).IsEqualTo("prod/audit/+/+/+/auth.login");
      await Assert.That(convention.BuildBatchFilter()).IsEqualTo("prod/audit/batch");
   }

   [Test]
   public async Task InvalidPrefixesThrowArgumentException()
   {
      await Assert.That(() => new AuditMqttTopicConvention("///")).Throws<ArgumentException>();
      await Assert.That(() => new AuditMqttTopicConvention("beskar/+/audit")).Throws<ArgumentException>();
      await Assert.That(() => new AuditMqttTopicConvention("beskar/#")).Throws<ArgumentException>();
      await Assert.That(() => new AuditMqttTopicConvention("beskar//audit")).Throws<ArgumentException>();
   }
}
