//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace RPFPackLib.Crypto;

public sealed class CryptoKeyset
{
    public byte[] Data { get; set; }

    public uint[] RoundKeys = new uint[60];
    public byte[][] OutputTables = new byte[16][];

    public static CryptoKeyset Parse(ReadOnlySpan<byte> blob)
    {
        uint magic = BinaryPrimitives.ReadUInt32LittleEndian(blob[0..]);

        var keyset = new CryptoKeyset();
        keyset.Data = blob.ToArray();

        if (blob.Length == 0x10F4)
        {
            keyset.RoundKeys = MemoryMarshal.Cast<byte, uint>(blob[4..]).Slice(0, 60).ToArray();

            int tableBase = 4 + 240;
            for (int i = 0; i < 16; i++)
                keyset.OutputTables[i] = blob.Slice(tableBase + i * 256, 256).ToArray();
        }

        return keyset;
    }
}
