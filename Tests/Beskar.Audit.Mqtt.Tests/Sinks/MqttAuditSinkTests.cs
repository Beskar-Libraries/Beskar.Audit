using System.Text;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Mqtt.Enums;
using Beskar.Audit.Mqtt.Options;
using Beskar.Audit.Mqtt.Serialization;
using Beskar.Audit.Mqtt.Sinks;
using Beskar.Mqtt.Protocol.Enums;
using Beskar.Mqtt.Protocol.Models;

namespace Beskar.Audit.Mqtt.Tests.Sinks;

public sealed class MqttAuditSinkTests
{
   [Test]
   [Timeout(10_000)]
   public async Task PublishesWithQosAtMostOnce(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("sink-qos0-pub");

      var captured = new TaskCompletionSource<MqttPublishMessage>(TaskCreationOptions.RunContinuationsAsynchronously);

      using var intercept = harness.Server.Events.OnPublishIntercept.Add((ctx, _) =>
      {
         captured.TrySetResult(ctx.PublishMessage);
      });

      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         QualityOfService = QualityOfServiceType.AtMostOnce
      });

      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "qos0.ev"), ct);

      var message = await captured.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(message.QualityOfService).IsEqualTo(QualityOfServiceType.AtMostOnce);
      await Assert.That(sink.TotalMessagesPublished).IsEqualTo(1);
      await Assert.That(sink.TotalRecordsPublished).IsEqualTo(1);
   }

   [Test]
   [Timeout(10_000)]
   public async Task PublishesWithQosExactlyOnce(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("sink-qos2-pub");

      var captured = new TaskCompletionSource<MqttPublishMessage>(TaskCreationOptions.RunContinuationsAsynchronously);

      using var intercept = harness.Server.Events.OnPublishIntercept.Add((ctx, _) =>
      {
         captured.TrySetResult(ctx.PublishMessage);
      });

      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         QualityOfService = QualityOfServiceType.ExactlyOnce
      });

      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "qos2.ev"), ct);

      var message = await captured.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(message.QualityOfService).IsEqualTo(QualityOfServiceType.ExactlyOnce);
      await Assert.That(sink.TotalMessagesPublished).IsEqualTo(1);
   }

   [Test]
   [Timeout(10_000)]
   public async Task PublishesWithRetainFlagTrue(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("sink-retain-pub");

      var captured = new TaskCompletionSource<MqttPublishMessage>(TaskCreationOptions.RunContinuationsAsynchronously);

      using var intercept = harness.Server.Events.OnPublishIntercept.Add((ctx, _) =>
      {
         captured.TrySetResult(ctx.PublishMessage);
      });

      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         Retain = true
      });

      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "retain.ev"), ct);

      var message = await captured.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(message.Retain).IsTrue();
   }

   [Test]
   [Timeout(10_000)]
   public async Task PublishesWithMessageExpiryIntervalSeconds(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("sink-expiry-pub");

      var captured = new TaskCompletionSource<MqttPublishMessage>(TaskCreationOptions.RunContinuationsAsynchronously);

      using var intercept = harness.Server.Events.OnPublishIntercept.Add((ctx, _) =>
      {
         captured.TrySetResult(ctx.PublishMessage);
      });

      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         MessageExpiryIntervalSeconds = 3600
      });

      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "expiry.ev"), ct);

      var message = await captured.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(message.MessageExpiryInterval).IsEqualTo(3600u);
   }

   [Test]
   [Timeout(10_000)]
   public async Task OmitsMetadataUserPropertiesWhenDisabledWhilePreservingSignature(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      const string secret = "no-meta-secret";
      var publisher = await harness.ConnectClientAsync("sink-nometa-pub");

      var captured = new TaskCompletionSource<MqttPublishMessage>(TaskCreationOptions.RunContinuationsAsynchronously);

      using var intercept = harness.Server.Events.OnPublishIntercept.Add((ctx, _) =>
      {
         captured.TrySetResult(ctx.PublishMessage);
      });

      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         IncludeMetadataUserProperties = false,
         HmacSecret = secret
      });

      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "nometa.ev"), ct);

      var message = await captured.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
      var props = message.UserProperties.ToDictionary(static p => p.Name, static p => Encoding.UTF8.GetString(p.Value.Span), StringComparer.Ordinal);

      await Assert.That(props.Count).IsEqualTo(1);
      await Assert.That(props.ContainsKey(AuditMqttHeaderNames.DefaultSignatureHeader)).IsTrue();
      await Assert.That(AuditMqttSignature.VerifySignature(message.Topic.AsSpan(), message.Payload.Span, props[AuditMqttHeaderNames.DefaultSignatureHeader], secret)).IsTrue();
   }

   [Test]
   [Timeout(10_000)]
   public async Task OmitsAllUserPropertiesWhenMetadataDisabledAndUnsigned(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("sink-bare-pub");

      var captured = new TaskCompletionSource<MqttPublishMessage>(TaskCreationOptions.RunContinuationsAsynchronously);

      using var intercept = harness.Server.Events.OnPublishIntercept.Add((ctx, _) =>
      {
         captured.TrySetResult(ctx.PublishMessage);
      });

      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         IncludeMetadataUserProperties = false
      });

      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "bare.ev"), ct);

      var message = await captured.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      await Assert.That(message.UserProperties.Count).IsEqualTo(0);
   }

   [Test]
   [Timeout(10_000)]
   public async Task UsesCustomSignatureHeaderNameOnSingleAndBatchPublishes(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      const string secret = "sink-custom-hdr-secret";
      const string headerName = "x-beskar-custom-hmac";
      var publisher = await harness.ConnectClientAsync("sink-chdr-pub");

      var captured = new List<MqttPublishMessage>();
      var twoArrived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

      using var intercept = harness.Server.Events.OnPublishIntercept.Add((ctx, _) =>
      {
         lock (captured)
         {
            captured.Add(ctx.PublishMessage);

            if (captured.Count == 2)
            {
               twoArrived.TrySetResult();
            }
         }
      });

      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         HmacSecret = secret,
         SignatureHeaderName = headerName,
         BatchMode = AuditMqttBatchMode.SingleNdjsonMessage
      });

      await sink.WriteAsync(MqttTestHarness.CreateRecord(eventCode: "chdr.single"), ct);
      await sink.WriteBatchAsync([MqttTestHarness.CreateRecord(eventCode: "chdr.batch.1"), MqttTestHarness.CreateRecord(eventCode: "chdr.batch.2")], ct);

      await twoArrived.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);

      for (var i = 0; i < captured.Count; i++)
      {
         var msg = captured[i];
         var found = AuditMqttSignature.TryGetUserPropertyValue(msg.UserProperties, Encoding.UTF8.GetBytes(headerName), out var sig);

         await Assert.That(found).IsTrue();
         await Assert.That(AuditMqttSignature.VerifySignature(msg.Topic.AsSpan(), msg.Payload.Span, sig.Span, Encoding.UTF8.GetBytes(secret))).IsTrue();
      }
   }

   [Test]
   [Timeout(10_000)]
   public async Task NdjsonBatchIncludesBatchCountUserPropertyAndNdjsonContentType(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("sink-bcount-pub");

      var captured = new TaskCompletionSource<MqttPublishMessage>(TaskCreationOptions.RunContinuationsAsynchronously);

      using var intercept = harness.Server.Events.OnPublishIntercept.Add((ctx, _) =>
      {
         captured.TrySetResult(ctx.PublishMessage);
      });

      using var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         BatchMode = AuditMqttBatchMode.SingleNdjsonMessage,
         IncludeMetadataUserProperties = true
      });

      await sink.WriteBatchAsync(
         [
            MqttTestHarness.CreateRecord(eventCode: "b.1", sequence: 1),
            MqttTestHarness.CreateRecord(eventCode: "b.2", sequence: 2),
            MqttTestHarness.CreateRecord(eventCode: "b.3", sequence: 3)
         ],
         ct);

      var message = await captured.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
      var foundCount = AuditMqttSignature.TryGetUserPropertyValue(message.UserProperties, AuditMqttHeaderNames.BatchCount, out var countBytes);

      await Assert.That(message.ContentType).IsEqualTo(AuditMqttHeaderNames.NdjsonContentType);
      await Assert.That(foundCount).IsTrue();
      await Assert.That(Encoding.UTF8.GetString(countBytes.Span)).IsEqualTo("3");
   }

   [Test]
   [Timeout(10_000)]
   public async Task GlobalScopeRecordOmitsAuditScopeUserPropertyAndEmptyTraceOmitsTraceProperty(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("sink-global-pub");

      var captured = new TaskCompletionSource<MqttPublishMessage>(TaskCreationOptions.RunContinuationsAsynchronously);

      using var intercept = harness.Server.Events.OnPublishIntercept.Add((ctx, _) =>
      {
         captured.TrySetResult(ctx.PublishMessage);
      });

      using var sink = new MqttAuditSink(publisher);
      var globalRecord = MqttTestHarness.CreateRecord(
         eventCode: "system.boot",
         scopeType: null,
         scopeId: null,
         traceId: null);

      await sink.WriteAsync(globalRecord, ct);

      var message = await captured.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
      var hasScope = AuditMqttSignature.TryGetUserPropertyValue(message.UserProperties, AuditMqttHeaderNames.Scope, out _);
      var hasTrace = AuditMqttSignature.TryGetUserPropertyValue(message.UserProperties, AuditMqttHeaderNames.TraceId, out _);
      var hasCode = AuditMqttSignature.TryGetUserPropertyValue(message.UserProperties, AuditMqttHeaderNames.EventCode, out _);

      await Assert.That(hasScope).IsFalse();
      await Assert.That(hasTrace).IsFalse();
      await Assert.That(hasCode).IsTrue();
   }

   [Test]
   [Timeout(10_000)]
   public async Task TopicSelectorReturningEmptyOrWhitespaceThrowsInvalidOperationException(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("sink-empty-topic-pub");

      using var emptySelectorSink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         TopicSelector = static _ => string.Empty
      });

      using var whitespaceSelectorSink = new MqttAuditSink(publisher, new MqttAuditSinkOptions
      {
         TopicSelector = static _ => "   "
      });

      var record = MqttTestHarness.CreateRecord();

      await Assert.That(async () => await emptySelectorSink.WriteAsync(record, ct)).Throws<InvalidOperationException>();
      await Assert.That(async () => await whitespaceSelectorSink.WriteAsync(record, ct)).Throws<InvalidOperationException>();
   }

   [Test]
   [Timeout(10_000)]
   public async Task WriteBatchAsyncHandlesEmptyListAndGuardsNullListOrNullElement(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("sink-batch-guard-pub");

      using var sink = new MqttAuditSink(publisher);
      var record = MqttTestHarness.CreateRecord();

      await sink.WriteBatchAsync([], ct);

      await Assert.That(sink.TotalMessagesPublished).IsEqualTo(0);
      await Assert.That(sink.TotalRecordsPublished).IsEqualTo(0);
      await Assert.That(async () => await sink.WriteAsync(null!, ct)).Throws<ArgumentNullException>();
      await Assert.That(async () => await sink.WriteBatchAsync(null!, ct)).Throws<ArgumentNullException>();
      await Assert.That(async () => await sink.WriteBatchAsync([record, null!], ct)).Throws<ArgumentNullException>();
      await Assert.That(sink.TotalMessagesPublished).IsEqualTo(0);
   }

   [Test]
   [Timeout(10_000)]
   public async Task DisposeIsIdempotentAndSubsequentWritesThrowObjectDisposedException(CancellationToken ct)
   {
      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var publisher = await harness.ConnectClientAsync("sink-dispose-pub");

      var sink = new MqttAuditSink(publisher, new MqttAuditSinkOptions { HmacSecret = "dispose-secret" });
      sink.Dispose();
      sink.Dispose();

      var record = MqttTestHarness.CreateRecord();

      await Assert.That(async () => await sink.WriteAsync(record, ct)).Throws<ObjectDisposedException>();
      await Assert.That(async () => await sink.WriteBatchAsync([record], ct)).Throws<ObjectDisposedException>();
   }

   [Test]
   [Timeout(10_000)]
   public async Task ConstructorGuardsNullClientAndNullTopicConvention(CancellationToken ct)
   {
      await Assert.That(() => new MqttAuditSink(null!)).Throws<ArgumentNullException>();

      await using var harness = await MqttTestHarness.StartMemoryAsync();
      var client = await harness.ConnectClientAsync("sink-ctor-guard");

      await Assert.That(() => new MqttAuditSink(client, new MqttAuditSinkOptions { TopicConvention = null! })).Throws<ArgumentException>();
   }
}
