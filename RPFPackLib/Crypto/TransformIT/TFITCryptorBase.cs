//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

namespace RPFPackLib.Crypto.TransformIT;

public abstract class TFITCryptorBase : ICryptor
{
    public byte[] Iv { get; set; } = new byte[16];
    public int IvSize { get; set; }
    public CryptoKeyset KeySet { get; set; }

    public bool Setup(CryptoKeyset keySet, ReadOnlySpan<byte> iv, CryptoOperation operation)
    {
        if (keySet is null)
            return false;

        if (!SelectMode(operation))
            return false;

        if (Init(keySet, iv))
            return false;

        iv.CopyTo(Iv);
        IvSize = iv.Length;

        KeySet = keySet;

        return true;
    }

    public abstract bool Init(CryptoKeyset keyset, ReadOnlySpan<byte> iv);

    public abstract bool SelectMode(CryptoOperation operation);

    public abstract void TransformBlock(Span<byte> input, Span<byte> output);
}
