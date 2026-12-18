using System.Security.Cryptography;
using Beskar.Audit.Contracts.Enums;
using Beskar.Audit.Contracts.Interfaces;

namespace Beskar.Audit.Integrity;

/// <summary>
/// Asymmetric ECDSA NIST P-256 checkpoint signer allowing offline verification using only an exported public key PEM.
/// </summary>
public sealed class EcdsaAuditCheckpointSigner : IAuditCheckpointSigner, IDisposable
{
   private readonly ECDsa _ecdsa;
   private readonly bool _ownsKey;
   private int _disposed;

   /// <inheritdoc />
   public string KeyId { get; }

   /// <inheritdoc />
   public AuditCheckpointAlgorithm Algorithm => AuditCheckpointAlgorithm.EcdsaP256;

   /// <summary>Creates a signer backed by a newly generated ECDSA NIST P-256 keypair.</summary>
   public EcdsaAuditCheckpointSigner(string keyId = "es256-v1")
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(keyId);

      _ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
      _ownsKey = true;
      KeyId = keyId;
   }

   /// <summary>Creates a signer wrapping an existing <see cref="ECDsa"/> key instance.</summary>
   public EcdsaAuditCheckpointSigner(ECDsa ecdsa, string keyId = "es256-v1", bool ownsKey = false)
   {
      ArgumentNullException.ThrowIfNull(ecdsa);
      ArgumentException.ThrowIfNullOrWhiteSpace(keyId);

      _ecdsa = ecdsa;
      _ownsKey = ownsKey;
      KeyId = keyId;
   }

   /// <summary>Exports the SubjectPublicKeyInfo public key in PEM format for offline auditors.</summary>
   public string ExportPublicKeyPem()
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      return _ecdsa.ExportSubjectPublicKeyInfoPem();
   }

   /// <summary>Exports the PKCS#8 private key in PEM format.</summary>
   public string ExportPrivateKeyPem()
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      return _ecdsa.ExportPkcs8PrivateKeyPem();
   }

   /// <summary>Creates a verification-only signer from a PEM-encoded ECDSA public key.</summary>
   public static EcdsaAuditCheckpointSigner FromPublicKeyPem(string publicKeyPem, string keyId = "es256-v1")
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(publicKeyPem);

      var ecdsa = ECDsa.Create();
      ecdsa.ImportFromPem(publicKeyPem);

      return new EcdsaAuditCheckpointSigner(ecdsa, keyId, ownsKey: true);
   }

   /// <summary>Creates a signer from a PEM-encoded ECDSA private key.</summary>
   public static EcdsaAuditCheckpointSigner FromPrivateKeyPem(string privateKeyPem, string keyId = "es256-v1")
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(privateKeyPem);

      var ecdsa = ECDsa.Create();
      ecdsa.ImportFromPem(privateKeyPem);

      return new EcdsaAuditCheckpointSigner(ecdsa, keyId, ownsKey: true);
   }

   /// <inheritdoc />
   public byte[] Sign(ReadOnlySpan<byte> payload)
   {
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

      return _ecdsa.SignData(payload, HashAlgorithmName.SHA256);
   }

   /// <inheritdoc />
   public bool Verify(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> signature)
   {
      if (Volatile.Read(ref _disposed) != 0 || signature.IsEmpty)
      {
         return false;
      }

      return _ecdsa.VerifyData(payload, signature, HashAlgorithmName.SHA256);
   }

   /// <inheritdoc />
   public void Dispose()
   {
      if (Interlocked.Exchange(ref _disposed, 1) != 0)
      {
         return;
      }

      if (_ownsKey)
      {
         _ecdsa.Dispose();
      }
   }
}
