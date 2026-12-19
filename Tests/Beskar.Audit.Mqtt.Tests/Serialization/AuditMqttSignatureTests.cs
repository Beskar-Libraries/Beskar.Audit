using System.Text;
using Beskar.Audit.Mqtt.Serialization;
using Beskar.Audit.Mqtt.Tests.Helpers;
using Beskar.Mqtt.Common.Builders.Common;
using Beskar.Mqtt.Protocol.Collections;

namespace Beskar.Audit.Mqtt.Tests.Serialization;

public sealed class AuditMqttSignatureTests
{
   [Test]
   public async Task TryGetUserPropertyValueRejectsExactDuplicateHeader()
   {
      var builder = new UserPropertyListBuilder();
      builder.Add("x-beskar-signature", "sha256=" + new string('a', 64));
      builder.Add("x-beskar-signature", "sha256=" + new string('b', 64));

      var collection = UserPropertyCollection.Create(builder.WrittenMemory);
      var found = AuditMqttSignature.TryGetUserPropertyValue(collection, "x-beskar-signature"u8, out var value);

      await Assert.That(found).IsFalse();
      await Assert.That(value.IsEmpty).IsTrue();
   }

   [Test]
   public async Task TryGetUserPropertyValueRejectsMixedCaseDuplicateHeader()
   {
      var builder = new UserPropertyListBuilder();
      builder.Add("x-beskar-signature", "sha256=" + new string('a', 64));
      builder.Add("X-Beskar-Signature", "sha256=" + new string('a', 64));

      var collection = UserPropertyCollection.Create(builder.WrittenMemory);
      var found = AuditMqttSignature.TryGetUserPropertyValue(collection, "x-beskar-signature"u8, out var value);

      await Assert.That(found).IsFalse();
      await Assert.That(value.IsEmpty).IsTrue();
   }

   [Test]
   public async Task TryGetUserPropertyValueReturnsFalseForEmptyHeaderNameAndMissingHeader()
   {
      var builder = new UserPropertyListBuilder();
      builder.Add("audit.code", "user.login");

      var collection = UserPropertyCollection.Create(builder.WrittenMemory);

      var emptyFound = AuditMqttSignature.TryGetUserPropertyValue(collection, [], out var emptyValue);
      var missingFound = AuditMqttSignature.TryGetUserPropertyValue(collection, "x-beskar-signature"u8, out var missingValue);

      await Assert.That(emptyFound).IsFalse();
      await Assert.That(emptyValue.IsEmpty).IsTrue();
      await Assert.That(missingFound).IsFalse();
      await Assert.That(missingValue.IsEmpty).IsTrue();
   }

   [Test]
   public async Task TryGetUserPropertyValueMatchesAcrossMultiSegmentReadOnlySequence()
   {
      var expectedSig = "sha256=" + new string('9', 64);
      var builder = new UserPropertyListBuilder();
      builder.Add("audit.code", "multi.seg");
      builder.Add("X-BeSkAr-SiGnAtUrE", expectedSig);

      var chunked = ByteSequenceSegment.CreateChunked(builder.WrittenMemory, chunkSize: 3);
      var collection = UserPropertyCollection.Create(chunked);

      var found = AuditMqttSignature.TryGetUserPropertyValue(collection, "x-beskar-signature"u8, out var extracted);

      await Assert.That(chunked.IsSingleSegment).IsFalse();
      await Assert.That(found).IsTrue();
      await Assert.That(Encoding.UTF8.GetString(extracted.Span)).IsEqualTo(expectedSig);
   }

   [Test]
   public async Task TryGetUserPropertyValueRejectsDuplicateHeaderInMultiSegmentSequence()
   {
      var builder = new UserPropertyListBuilder();
      builder.Add("x-beskar-signature", "sha256=" + new string('1', 64));
      builder.Add("X-BESKAR-SIGNATURE", "sha256=" + new string('2', 64));

      var chunked = ByteSequenceSegment.CreateChunked(builder.WrittenMemory, chunkSize: 4);
      var collection = UserPropertyCollection.Create(chunked);

      var found = AuditMqttSignature.TryGetUserPropertyValue(collection, "x-beskar-signature"u8, out var extracted);

      await Assert.That(found).IsFalse();
      await Assert.That(extracted.IsEmpty).IsTrue();
   }

   [Test]
   public async Task TopicBoundComputeAndVerifyRoundTripAcrossCharUtf8AndStringOverloads()
   {
      const string topic = "beskar/audit/guild/g-42/security/login";
      const string secret = "topic-bound-secret-key";
      var topicUtf8 = Encoding.UTF8.GetBytes(topic);
      var payload = "{\"code\":\"login\"}"u8.ToArray();
      var keyBytes = Encoding.UTF8.GetBytes(secret);

      var sigFromChars = AuditMqttSignature.ComputeSignature(topic.AsSpan(), payload, keyBytes);
      var sigFromUtf8 = AuditMqttSignature.ComputeSignature(topicUtf8, payload, keyBytes);

      var writtenUtf8 = new byte[71];
      AuditMqttSignature.WriteSignatureUtf8(topicUtf8, payload, keyBytes, writtenUtf8);

      await Assert.That(sigFromChars).IsEqualTo(sigFromUtf8);
      await Assert.That(Encoding.UTF8.GetString(writtenUtf8)).IsEqualTo(sigFromUtf8);
      await Assert.That(AuditMqttSignature.VerifySignature(topic.AsSpan(), payload, writtenUtf8, keyBytes)).IsTrue();
      await Assert.That(AuditMqttSignature.VerifySignature(topicUtf8, payload, writtenUtf8, keyBytes)).IsTrue();
      await Assert.That(AuditMqttSignature.VerifySignature(topic.AsSpan(), payload, sigFromChars, secret)).IsTrue();
   }

   [Test]
   public async Task TopicBoundSignatureRejectsCrossTopicTamperingAndDiffersFromPayloadOnlySignature()
   {
      const string secret = "cross-topic-secret";
      var keyBytes = Encoding.UTF8.GetBytes(secret);
      var payload = "{\"code\":\"transfer\"}"u8.ToArray();

      var topicSig = AuditMqttSignature.ComputeSignature("beskar/audit/guild/g-1/sec/transfer".AsSpan(), payload, keyBytes);
      var legacySig = AuditMqttSignature.ComputeSignature(payload, keyBytes);

      await Assert.That(topicSig).IsNotEqualTo(legacySig);
      await Assert.That(AuditMqttSignature.VerifySignature("beskar/audit/guild/g-2/sec/transfer".AsSpan(), payload, topicSig, secret)).IsFalse();
      await Assert.That(AuditMqttSignature.VerifySignature("beskar/audit/guild/g-1/sec/transfer".AsSpan(), payload, legacySig, secret)).IsFalse();
   }

   [Test]
   public async Task TopicBoundSignaturePreventsLengthPrefixBoundaryCollision()
   {
      var keyBytes = "boundary-key"u8.ToArray();

      var sig1 = AuditMqttSignature.ComputeSignature("a/b".AsSpan(), "c"u8, keyBytes);
      var sig2 = AuditMqttSignature.ComputeSignature("a".AsSpan(), "/bc"u8, keyBytes);

      await Assert.That(sig1).IsNotEqualTo(sig2);
      await Assert.That(AuditMqttSignature.VerifySignature("a".AsSpan(), "/bc"u8, Encoding.UTF8.GetBytes(sig1), keyBytes)).IsFalse();
      await Assert.That(AuditMqttSignature.VerifySignature("a/b".AsSpan(), "c"u8, Encoding.UTF8.GetBytes(sig2), keyBytes)).IsFalse();
   }

   [Test]
   public async Task VerifySignatureRejectsInvalidHexCharsWrongLengthAndUppercasePrefix()
   {
      var keyBytes = "hex-check-key"u8.ToArray();
      var payload = "hello"u8.ToArray();
      var topic = "beskar/audit/t"u8.ToArray();

      var invalidHex = Encoding.UTF8.GetBytes("sha256=" + new string('g', 64));
      var tooLong = Encoding.UTF8.GetBytes("sha256=" + new string('a', 65));
      var validTopicSig = AuditMqttSignature.ComputeSignature(topic, payload, keyBytes);
      var upperPrefix = Encoding.UTF8.GetBytes("SHA256=" + validTopicSig[7..]);

      await Assert.That(AuditMqttSignature.VerifySignature(payload, invalidHex, keyBytes)).IsFalse();
      await Assert.That(AuditMqttSignature.VerifySignature(topic, payload, invalidHex, keyBytes)).IsFalse();
      await Assert.That(AuditMqttSignature.VerifySignature(payload, tooLong, keyBytes)).IsFalse();
      await Assert.That(AuditMqttSignature.VerifySignature(topic, payload, tooLong, keyBytes)).IsFalse();
      await Assert.That(AuditMqttSignature.VerifySignature(topic, payload, upperPrefix, keyBytes)).IsFalse();
   }

   [Test]
   public async Task VerifySignatureAcceptsUppercaseHexDigest()
   {
      const string secret = "upper-hex-secret";
      var keyBytes = Encoding.UTF8.GetBytes(secret);
      var payload = "payload-bytes"u8.ToArray();
      var topic = "beskar/audit/guild/g-1/ops/ev";

      var payloadSig = AuditMqttSignature.ComputeSignature(payload, keyBytes);
      var upperPayloadSig = "sha256=" + payloadSig[7..].ToUpperInvariant();

      var topicSig = AuditMqttSignature.ComputeSignature(topic.AsSpan(), payload, keyBytes);
      var upperTopicSig = "sha256=" + topicSig[7..].ToUpperInvariant();

      await Assert.That(AuditMqttSignature.VerifySignature(payload, upperPayloadSig, secret)).IsTrue();
      await Assert.That(AuditMqttSignature.VerifySignature(topic.AsSpan(), payload, upperTopicSig, secret)).IsTrue();
   }

   [Test]
   public async Task ComputeAndWriteSignatureThrowArgumentExceptionOnEmptyKey()
   {
      var payload = "data"u8.ToArray();
      var topicUtf8 = "topic"u8.ToArray();
      var dest = new byte[71];

      await Assert.That(() => AuditMqttSignature.ComputeSignature(payload, [])).Throws<ArgumentException>();
      await Assert.That(() => AuditMqttSignature.ComputeSignature("topic".AsSpan(), payload, [])).Throws<ArgumentException>();
      await Assert.That(() => AuditMqttSignature.ComputeSignature(topicUtf8, payload, [])).Throws<ArgumentException>();
      await Assert.That(() => AuditMqttSignature.WriteSignatureUtf8(payload, [], dest)).Throws<ArgumentException>();
      await Assert.That(() => AuditMqttSignature.WriteSignatureUtf8(topicUtf8, payload, [], dest)).Throws<ArgumentException>();
   }

   [Test]
   public async Task VerifySignatureReturnsFalseOnEmptyKeyOrEmptySecret()
   {
      var payload = "data"u8.ToArray();
      var topicUtf8 = "topic"u8.ToArray();
      var fakeSig = Encoding.UTF8.GetBytes("sha256=" + new string('0', 64));
      var fakeSigStr = "sha256=" + new string('0', 64);

      await Assert.That(AuditMqttSignature.VerifySignature(payload, fakeSig, [])).IsFalse();
      await Assert.That(AuditMqttSignature.VerifySignature("topic".AsSpan(), payload, fakeSig, [])).IsFalse();
      await Assert.That(AuditMqttSignature.VerifySignature(topicUtf8, payload, fakeSig, [])).IsFalse();
      await Assert.That(AuditMqttSignature.VerifySignature(payload, fakeSigStr, string.Empty)).IsFalse();
      await Assert.That(AuditMqttSignature.VerifySignature("topic".AsSpan(), payload, fakeSigStr, string.Empty)).IsFalse();
      await Assert.That(AuditMqttSignature.VerifySignature("topic".AsSpan(), payload, null, "secret")).IsFalse();
   }

   [Test]
   public async Task WriteSignatureUtf8ThrowsOnShortBufferAndSucceedsAtExactLength()
   {
      var payload = "data"u8.ToArray();
      var topicUtf8 = "beskar/audit/test"u8.ToArray();
      var keyBytes = "write-key"u8.ToArray();
      var shortBuffer = new byte[70];
      var exactBuffer = new byte[71];

      await Assert.That(() => AuditMqttSignature.WriteSignatureUtf8(payload, keyBytes, shortBuffer)).Throws<ArgumentException>();
      await Assert.That(() => AuditMqttSignature.WriteSignatureUtf8(topicUtf8, payload, keyBytes, shortBuffer)).Throws<ArgumentException>();

      AuditMqttSignature.WriteSignatureUtf8(payload, keyBytes, exactBuffer);
      await Assert.That(AuditMqttSignature.VerifySignature(payload, exactBuffer, keyBytes)).IsTrue();

      AuditMqttSignature.WriteSignatureUtf8(topicUtf8, payload, keyBytes, exactBuffer);
      await Assert.That(AuditMqttSignature.VerifySignature(topicUtf8, payload, exactBuffer, keyBytes)).IsTrue();
   }

   [Test]
   public async Task TopicBoundSignatureHandlesPooledTopicAndSecretExceeding256Bytes()
   {
      var longTopic = "beskar/audit/" + new string('t', 320) + "/日本語";
      var longSecret = new string('s', 350) + "🔐";
      var payload = "{\"code\":\"pooled\"}"u8.ToArray();
      var keyBytes = Encoding.UTF8.GetBytes(longSecret);

      var topicSig = AuditMqttSignature.ComputeSignature(longTopic.AsSpan(), payload, keyBytes);
      var payloadSig = AuditMqttSignature.ComputeSignature(payload, keyBytes);

      await Assert.That(AuditMqttSignature.VerifySignature(longTopic.AsSpan(), payload, topicSig, longSecret)).IsTrue();
      await Assert.That(AuditMqttSignature.VerifySignature(longTopic.AsSpan(), payload, Encoding.UTF8.GetBytes(topicSig), keyBytes)).IsTrue();
      await Assert.That(AuditMqttSignature.VerifySignature(payload, payloadSig, longSecret)).IsTrue();
      await Assert.That(AuditMqttSignature.VerifySignature((longTopic + "x").AsSpan(), payload, topicSig, longSecret)).IsFalse();
   }

   [Test]
   public async Task TopicBoundStringVerifyReturnsFalseForNonAscii71CharHeader()
   {
      var nonAsciiHeader = "sha256=" + new string('é', 64);

      await Assert.That(AuditMqttSignature.VerifySignature("beskar/audit/t".AsSpan(), "payload"u8, nonAsciiHeader, "secret")).IsFalse();
   }
}
