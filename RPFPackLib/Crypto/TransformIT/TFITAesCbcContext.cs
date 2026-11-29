//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

namespace RPFPackLib.Crypto.TransformIT;

public sealed class TFITAesCbcContext
{
    public readonly uint[] RoundKeys = new uint[60];
    public readonly byte[][] OutputTables = new byte[16][];
    public byte[] Iv = new byte[16];

    public bool InitContext(CryptoKeyset keyset, ReadOnlySpan<byte> iv)
    {
        ArgumentNullException.ThrowIfNull(keyset, nameof(keyset));

        keyset.RoundKeys.AsSpan().CopyTo(RoundKeys);

        for (int i = 0; i < 16; i++)
            OutputTables[i] = (byte[])keyset.OutputTables[i].Clone();

        SetIv(iv);
        return true;
    }

    public void SetIv(ReadOnlySpan<byte> iv)
    {
        ArgumentOutOfRangeException.ThrowIfNotEqual(iv.Length, 16, nameof(iv.Length));

        iv.CopyTo(Iv);
    }

    public void TransformBlock(Span<byte> input, Span<byte> output)
    {
        TFITWhiteboxCbcAes.CbcDecrypt(this, input);
    }
}
