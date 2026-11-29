//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

namespace RPFPackLib.Crypto.TransformIT;

public class TFITAesCbc16_Cryptor : TFITCryptorBase
{
    protected TFITAesCbcContext? Decryptor => new();
    protected TFITAesCbcContext? Encryptor => null;

    public TFITAesCbcContext? Context;

    public override bool Init(CryptoKeyset keyset, ReadOnlySpan<byte> iv)
    {
        return Context!.InitContext(keyset, iv);
    }

    public override bool SelectMode(CryptoOperation operation)
    {
        if (operation == CryptoOperation.DecryptOnly || operation == CryptoOperation.EncryptDecrypt)
        {
            Context = Decryptor;
            return true;
        }
        else if (operation == CryptoOperation.EncryptOnly)
        {
            return false;
        }


        return true;
    }

    public override void TransformBlock(Span<byte> input, Span<byte> output)
    {
        Context.TransformBlock(input, output);
    }
}
