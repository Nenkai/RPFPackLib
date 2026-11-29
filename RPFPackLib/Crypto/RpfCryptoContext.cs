//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

using Microsoft.Extensions.Logging;

using RPFPackLib.Crypto.TransformIT;

using System.Security.Cryptography;

namespace RPFPackLib.Crypto;

public class RpfCryptoContext
{
    private ILogger _logger;

    public int KeyId { get; set; }
    public CryptoOperation Operation { get; set; }
    public CryptoAlgorithm CryptoAlgo { get; set; }
    public ICryptor? Cryptor { get; set; }

    static CryptoAlgorithm[] CryptoKindToCryptoAlgo = 
    [
        /* 0 */ CryptoAlgorithm.None, 
        /* 1 */ CryptoAlgorithm.AES_CBC, 
        /* 2 */ CryptoAlgorithm.AES_ECB,
        /* 3 */ CryptoAlgorithm.TransformIT_WhiteboxCbc_Decrypt,
        /* 4 */ CryptoAlgorithm.TransformIT_WhiteboxCbc_Decrypt,
        /* 5 */ CryptoAlgorithm.TransformIT_WhiteboxCbc_Decrypt, 
        /* 6 */ CryptoAlgorithm.TransformIT_WhiteboxEcb_Decrypt, 
        /* 7 */ CryptoAlgorithm.TransformIT_WhiteboxEcb_Decrypt, 
        /* 8 */ CryptoAlgorithm.TransformIT_WhiteboxEcb_Decrypt,
        /* 9 */ CryptoAlgorithm.None,
        /* 11 */ CryptoAlgorithm.TransformIT_WhiteboxCbc_Decrypt,
        /* 12 */ CryptoAlgorithm.TransformIT_WhiteboxCbc_Decrypt,
        /* 13 */ CryptoAlgorithm.TransformIT_WhiteboxCbc_Decrypt, 
        /* 14 */ CryptoAlgorithm.TransformIT_WhiteboxCbc_Encrypt, // guessed
        /* 15 */ CryptoAlgorithm.TransformIT_WhiteboxCtr_Encrypt, // guessed
        /* 16 */ CryptoAlgorithm.TransformIT_WhiteboxEcb_Encrypt, // guessed
        /* 17 */ CryptoAlgorithm.TransformIT_WhiteboxCbc_Decrypt,
        /* 18 */ CryptoAlgorithm.TransformIT_WhiteboxCtr_Decrypt
     ];

    public RpfCryptoContext(ILoggerFactory? loggerFactory = null)
    {
        if (loggerFactory is not null)
            _logger = loggerFactory.CreateLogger<RpfCryptoContext>();
    }

    public static RpfCryptoContext CreateContext(CryptoParams cryptoParams, ILoggerFactory? loggerFactory = null)
    {
        CryptoAlgorithm cryptoMode = CryptoKindToCryptoAlgo[cryptoParams.Kind];

        var cryptoContext = new RpfCryptoContext(loggerFactory);
        if (!cryptoContext.Setup(CryptoOperation.DecryptOnly, cryptoMode, cryptoParams.KeyId, cryptoParams.IV))
            throw new CryptographicException("Failed to setup crypto context!");

        return cryptoContext;
    }

    public bool Setup(CryptoOperation operation, CryptoAlgorithm cryptoType, int keyId, ReadOnlySpan<byte> iv)
    {
        if (Cryptor is null || cryptoType != CryptoAlgo)
        {
            Cryptor = CreateCryptor(cryptoType);
            if (Cryptor is null)
            {
                _logger?.LogInformation("Could not create cryptor with type {}! Likely not supported, or invalid.", cryptoType);
                return false;
            }
        }

        KeyId = keyId;
        Operation = operation;
        CryptoAlgo = cryptoType;

        CryptoKeyset? keyset = FindKeyset(keyId, cryptoType, operation);
        if (keyset is null)
        {
            _logger?.LogInformation("Could not find crypto keyset with type {}, key id 0x{:X8}!", cryptoType, keyId);
            return false;
        } 

        Cryptor?.Setup(keyset, iv, operation);
        return true;
    }

    private ICryptor? CreateCryptor(CryptoAlgorithm cryptoType)
    {
        return cryptoType switch
        {
            CryptoAlgorithm.TransformIT_WhiteboxCbc_Decrypt => new TFITAesCbc16_Cryptor(),
            CryptoAlgorithm.TransformIT_WhiteboxCtr_Decrypt => new TFIT_AesCtr17_Cryptor(),
            _ => null,
        };
    }

    public CryptoKeyset? FindKeyset(int actualKeyId, CryptoAlgorithm cryptoType, CryptoOperation operation)
    {
        int upperBits;
        if ((uint)(cryptoType - 16) > 5)
            upperBits = 0;
        else
            upperBits = ((operation == CryptoOperation.EncryptDecrypt) ? 1 : 0) | 2;

        // Crypto::GetKeysetById(a1: (keytype << 24) | (unsigned __int64)(actualKeyId << 32));
        CryptoKeysetStore.Keysets.TryGetValue((upperBits, actualKeyId), out CryptoKeyset? keySet);
        return keySet;
    }


    public enum CryptoAlgorithm
    {
        None = 0,

        // Regular aes, passed to WolfSSL
        AES_CBC = 1,
        AES_ECB = 2,
        AES_3_Stubbed = 3, // passed to aes factory, but uses dummy vtable

        // These three are guessed, but should be fair guesses
        TransformIT_WhiteboxCbc_Encrypt = 13,
        TransformIT_WhiteboxCtr_Encrypt = 14,
        TransformIT_WhiteboxEcb_Encrypt = 15,

        // Decrypt whiteboxes only
        TransformIT_WhiteboxCbc_Decrypt = 16,
        TransformIT_WhiteboxCtr_Decrypt = 17,
        TransformIT_WhiteboxEcb_Decrypt = 18, // TODO.

        // Both whiteboxes
        TransformIT_WhiteboxCbc_EncryptDecrypt = 19, // TODO.
        TransformIT_WhiteboxCtr_EncryptDecrypt = 20, // TODO.
        TransformIT_WhiteboxEcb_EncryptDecrypt = 21, // TODO.
    }
}
