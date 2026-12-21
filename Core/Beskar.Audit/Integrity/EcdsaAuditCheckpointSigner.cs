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
   private readonly Lock _gate = new();
   private bool _disposed;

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

   /// <summary>Creates a signer wrapping an existing <see cref="ECDsa"/> NIST P-256 key instance.</summary>
   public EcdsaAuditCheckpointSigner(ECDsa ecdsa, string keyId = "es256-v1", bool ownsKey = false)
   {
      ArgumentNullException.ThrowIfNull(ecdsa);
      ArgumentException.ThrowIfNullOrWhiteSpace(keyId);

      ValidateNistP256(ecdsa);

      _ecdsa = ecdsa;
      _ownsKey = ownsKey;
      KeyId = keyId;
   }

   /// <summary>Exports the SubjectPublicKeyInfo public key in PEM format for offline auditors.</summary>
   public string ExportPublicKeyPem()
   {
      using (_gate.EnterScope())
      {
         ObjectDisposedException.ThrowIf(_disposed, this);
         return _ecdsa.ExportSubjectPublicKeyInfoPem();
      }
   }

   /// <summary>Exports the PKCS#8 private key in PEM format.</summary>
   public string ExportPrivateKeyPem()
   {
      using (_gate.EnterScope())
      {
         ObjectDisposedException.ThrowIf(_disposed, this);
         return _ecdsa.ExportPkcs8PrivateKeyPem();
      }
   }

   /// <summary>Creates a verification-only signer from a PEM-encoded ECDSA public key.</summary>
   public static EcdsaAuditCheckpointSigner FromPublicKeyPem(string publicKeyPem, string keyId = "es256-v1")
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(publicKeyPem);

      var ecdsa = ECDsa.Create();

      try
      {
         ecdsa.ImportFromPem(publicKeyPem);
         return new EcdsaAuditCheckpointSigner(ecdsa, keyId, ownsKey: true);
      }
      catch
      {
         ecdsa.Dispose();
         throw;
      }
   }

   /// <summary>Creates a signer from a PEM-encoded ECDSA private key.</summary>
   public static EcdsaAuditCheckpointSigner FromPrivateKeyPem(string privateKeyPem, string keyId = "es256-v1")
   {
      ArgumentException.ThrowIfNullOrWhiteSpace(privateKeyPem);

      var ecdsa = ECDsa.Create();

      try
      {
         ecdsa.ImportFromPem(privateKeyPem);
         ValidateHasPrivateKey(ecdsa);
         return new EcdsaAuditCheckpointSigner(ecdsa, keyId, ownsKey: true);
      }
      catch
      {
         ecdsa.Dispose();
         throw;
      }
   }

   /// <inheritdoc />
   public byte[] Sign(ReadOnlySpan<byte> payload)
   {
      using (_gate.EnterScope())
      {
         ObjectDisposedException.ThrowIf(_disposed, this);
         return _ecdsa.SignData(payload, HashAlgorithmName.SHA256);
      }
   }

   /// <inheritdoc />
   public bool Verify(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> signature)
   {
      if (signature.IsEmpty)
      {
         return false;
      }

      using (_gate.EnterScope())
      {
         if (_disposed)
         {
            return false;
         }

         return _ecdsa.VerifyData(payload, signature, HashAlgorithmName.SHA256);
      }
   }

   /// <inheritdoc />
   public void Dispose()
   {
      using (_gate.EnterScope())
      {
         if (_disposed)
         {
            return;
         }

         _disposed = true;

         if (_ownsKey)
         {
            _ecdsa.Dispose();
         }
      }
   }

   private static void ValidateHasPrivateKey(ECDsa ecdsa)
   {
      ECParameters parameters;

      try
      {
         parameters = ecdsa.ExportParameters(includePrivateParameters: true);
      }
      catch (CryptographicException ex)
      {
         throw new ArgumentException("PEM input does not contain a private ECDSA key.", nameof(ecdsa), ex);
      }

      try
      {
         if (parameters.D is null || parameters.D.Length == 0)
         {
            throw new ArgumentException("PEM input does not contain a private ECDSA key.", nameof(ecdsa));
         }
      }
      finally
      {
         if (parameters.D is not null)
         {
            CryptographicOperations.ZeroMemory(parameters.D);
         }
      }
   }

   private static void ValidateNistP256(ECDsa ecdsa)
   {
      if (ecdsa.KeySize != 256)
      {
         throw new ArgumentException("ECDSA key must use the NIST P-256 curve (256-bit key size).", nameof(ecdsa));
      }

      var parameters = ecdsa.ExportParameters(includePrivateParameters: false);
      var oid = parameters.Curve.Oid?.Value;
      var expectedOid = ECCurve.NamedCurves.nistP256.Oid.Value;

      if (!parameters.Curve.IsNamed
         || string.IsNullOrEmpty(oid)
         || !string.Equals(oid, expectedOid, StringComparison.Ordinal))
      {
         throw new ArgumentException("ECDSA key must use the NIST P-256 curve.", nameof(ecdsa));
      }
   }
}
