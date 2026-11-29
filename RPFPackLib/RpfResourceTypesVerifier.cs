//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

using NenTools.IO.Hashing;

namespace RPFPackLib;

public class RpfResourceTypesVerifier
{
    static readonly RpfFileType[] Types =
    [
        RpfFileType.Rpf,
        RpfFileType.Zdr,
        RpfFileType.Zft,
        RpfFileType.Zdd,
        RpfFileType.Ztd,
        RpfFileType.Zbn,
        RpfFileType.Zbdr,
        RpfFileType.Zbdd,
        RpfFileType.Zbft,
        RpfFileType.Zvert,
    ];

    static readonly bool[] LUT = BuildSpecial();

    static bool[] BuildSpecial()
    {
        var lut = new bool[256];
        foreach (var b in Types)
            lut[(byte)b] = true;
        return lut;
    }

    public static uint GetHash(ReadOnlySpan<byte> typesData)
    {
        var bitset = new byte[(typesData.Length + 7) / 8];
        for (int i = 0; i < typesData.Length; i++)
        {
            if (!LUT[typesData[i]])
                bitset[i / 8] |= (byte)(1 << (i % 8));
        }

        return CityHash.Hash(bitset);
    }
}
