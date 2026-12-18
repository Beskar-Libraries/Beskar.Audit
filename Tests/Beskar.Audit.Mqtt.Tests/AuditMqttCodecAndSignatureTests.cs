using System.Text;
using Beskar.Audit.Contracts.Models;
using Beskar.Audit.Mqtt.Serialization;
using Beskar.Mqtt.Common.Builders.Common;
using Beskar.Mqtt.Protocol.Collections;

namespace Beskar.Audit.Mqtt.Tests;

public sealed class AuditMqttCodecAndSignatureTests
{
   [Test]
   public async Task SingleRecordRoundTripsAllFieldsLosslessly()
   {
      var original = MqttTestHarness.CreateRecord();

      var bytes = AuditMqttWireCodec.SerializeRecord(original);
      var ok = AuditMqttWireCodec.TryDeserializeRecord(bytes, out var decoded);

      await Assert.That(ok).IsTrue();
      await Assert.That(decoded).IsNotNull();
      await Assert.That(decoded!.Id).IsEqualTo(original.Id);
      await Assert.That(decoded.OccurredAtUtc).IsEqualTo(original.OccurredAtUtc);
      await Assert.That(decoded.EventCode).IsEqualTo(original.EventCode);
      await Assert.That(decoded.EventVersion).IsEqualTo(original.EventVersion);
      await Assert.That(decoded.Category).IsEqualTo(original.Category);
      await Assert.That(decoded.Severity).IsEqualTo(original.Severity);
      await Assert.That(decoded.ScopeType).IsEqualTo(original.ScopeType);
      await Assert.That(decoded.ScopeId).IsEqualTo(original.ScopeId);
      await Assert.That(decoded.ActorId).IsEqualTo(original.ActorId);
      await Assert.That(decoded.TargetId).IsEqualTo(original.TargetId);
      await Assert.That(decoded.SubjectId).IsEqualTo(original.SubjectId);
      await Assert.That(decoded.Message).IsEqualTo(original.Message);
      await Assert.That(decoded.PayloadJson).IsEqualTo(original.PayloadJson);
      await Assert.That(decoded.ExtraJson).IsEqualTo(original.ExtraJson);
      await Assert.That(decoded.TraceId).IsEqualTo(original.TraceId);
      await Assert.That(decoded.CorrelationId).IsEqualTo(original.CorrelationId);
      await Assert.That(decoded.OperationId).IsEqualTo(original.OperationId);
      await Assert.That(decoded.ClientIp).IsEqualTo(original.ClientIp);
      await Assert.That(decoded.UserAgent).IsEqualTo(original.UserAgent);
      await Assert.That(decoded.ScopeSequence).IsEqualTo(original.ScopeSequence);
      await Assert.That(decoded.PreviousHash).IsEqualTo(original.PreviousHash);
      await Assert.That(decoded.Hash).IsEqualTo(original.Hash);
   }

   [Test]
   public async Task BatchNdjsonRoundTripsAndDecodersHandleValidAndInvalidPayloads()
   {
      var first = MqttTestHarness.CreateRecord(eventCode: "a.one", sequence: 1);
      var second = MqttTestHarness.CreateRecord(eventCode: "a.two", sequence: 2);

      var batchBytes = AuditMqttWireCodec.SerializeBatch([first, second]);
      var decodedBatch = AuditMqttBatchDecoder.Instance.Decode(batchBytes);
      var decodedSingle = AuditMqttRecordDecoder.Instance.Decode(AuditMqttWireCodec.SerializeRecord(first));

      await Assert.That(decodedBatch.Count).IsEqualTo(2);
      await Assert.That(decodedBatch[0].EventCode).IsEqualTo("a.one");
      await Assert.That(decodedBatch[1].EventCode).IsEqualTo("a.two");
      await Assert.That(decodedSingle.Id).IsEqualTo(first.Id);

      var withBom = new byte[] { 0xEF, 0xBB, 0xBF }.Concat(AuditMqttWireCodec.SerializeRecord(first)).ToArray();
      var bomList = new List<AuditRecord>();
      var bomOk = AuditMqttWireCodec.TryDeserializePayload(withBom, bomList, out var bomFailed);

      await Assert.That(bomOk).IsTrue();
      await Assert.That(bomFailed).IsEqualTo(0);
      await Assert.That(bomList.Count).IsEqualTo(1);

      var mixedPayload = Encoding.UTF8.GetBytes(
         Encoding.UTF8.GetString(AuditMqttWireCodec.SerializeRecord(first)) + "\n{bad-json}\n" +
         Encoding.UTF8.GetString(AuditMqttWireCodec.SerializeRecord(second)));

      var mixedList = new List<AuditRecord>();
      var mixedAllOk = AuditMqttWireCodec.TryDeserializePayload(mixedPayload, mixedList, out var mixedFailed);

      await Assert.That(mixedAllOk).IsFalse();
      await Assert.That(mixedFailed).IsEqualTo(1);
      await Assert.That(mixedList.Count).IsEqualTo(2);

      await Assert.That(() => AuditMqttRecordDecoder.Instance.Decode("{invalid"u8.ToArray())).Throws<FormatException>();
      await Assert.That(() => AuditMqttBatchDecoder.Instance.Decode(ReadOnlyMemory<byte>.Empty)).Throws<FormatException>();
   }

   [Test]
   public async Task SignatureSignVerifyAndCaseInsensitivePropertyExtractionWork()
   {
      var payload = """{"code":"test.event"}"""u8.ToArray();
      const string secret = "super-secret-signing-key";
      var keyBytes = Encoding.UTF8.GetBytes(secret);

      var sig = AuditMqttSignature.ComputeSignature(payload, keyBytes);

      await Assert.That(sig.StartsWith("sha256=", StringComparison.Ordinal)).IsTrue();
      await Assert.That(sig.Length).IsEqualTo(71);
      await Assert.That(AuditMqttSignature.VerifySignature(payload, sig, secret)).IsTrue();
      await Assert.That(AuditMqttSignature.VerifySignature(payload, sig, "wrong-secret")).IsFalse();
      await Assert.That(AuditMqttSignature.VerifySignature("tampered"u8, sig, secret)).IsFalse();
      await Assert.That(AuditMqttSignature.VerifySignature(payload, "md5=" + new string('0', 64), secret)).IsFalse();
      await Assert.That(AuditMqttSignature.VerifySignature(payload, "sha256=short", secret)).IsFalse();
      await Assert.That(AuditMqttSignature.VerifySignature(payload, null, secret)).IsFalse();

      var propBuilder = new UserPropertyListBuilder();
      propBuilder.Add("X-Beskar-Signature", sig);
      var collection = UserPropertyCollection.Create(propBuilder.WrittenMemory);

      var found = AuditMqttSignature.TryGetUserPropertyValue(collection, "x-beskar-signature"u8, out var extracted);

      await Assert.That(found).IsTrue();
      await Assert.That(Encoding.UTF8.GetString(extracted.Span)).IsEqualTo(sig);
   }
}
