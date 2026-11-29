//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

namespace RPFPackLib.Crypto.TransformIT;

public sealed class TFITAesCtrContext
{
    public uint[] RoundKeys { get; set; } = new uint[60];
    public byte[][] OutputTables { get; set; } = new byte[16][];

    public byte[] Counter { get; set; } = new byte[16];
    public int CounterSize { get; set; } = 16;
    public byte[] Leftover { get; set; } = new byte[16];
    public int LeftoverCount { get; set; }

    public bool InitContext(CryptoKeyset keyset, ReadOnlySpan<byte> iv, int counterSize = 16)
    {
        ArgumentNullException.ThrowIfNull(keyset, nameof(keyset));

        keyset.RoundKeys.AsSpan().CopyTo(RoundKeys);

        for (int i = 0; i < 16; i++)
            OutputTables[i] = (byte[])keyset.OutputTables[i].Clone();

        SetIv(iv, counterSize);
        return true;
    }

    public void SetIv(ReadOnlySpan<byte> iv, int counterSize = 16)
    {
        ArgumentOutOfRangeException.ThrowIfNotEqual(iv.Length, 16, nameof(iv.Length));
        if (counterSize < 1 || counterSize > 16)
            throw new ArgumentOutOfRangeException(nameof(counterSize), $"{nameof(counterSize)} must be 1..16");

        iv.CopyTo(Counter);
        CounterSize = counterSize;

        Leftover.AsSpan().Clear();
        LeftoverCount = 0;
    }

    public void TransformBlock(Span<byte> input, Span<byte> output)
    {
        TFITWhiteboxCtrAes.Crypt(this, input, output);
    }
}
