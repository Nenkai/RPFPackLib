//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

using Syroot.BinaryData;

namespace RPFPackLib.Sections;

// 0x97C27D974803FFEC
public class RPFFile_97C27D974803FFEC : RPFSectionEntryBase
{
    public List<int> Data { get; set; } = [];

    public override void Read(ReadOnlyMemoryStream stream)
    {
        long basePos = stream.Position;

        uint dataOffset = stream.ReadUInt32();
        uint bits = stream.ReadUInt32();
        uint numData = bits & 0x1FFFFFFF; // 29 bits
        uint indexSize = (bits >> 29);

        for (int i = 0; i < numData; i++)
        {
            stream.Position = basePos + dataOffset + (i * indexSize);
            Data.Add(indexSize switch
            {
                1 => stream.Read1Byte(),
                2 => stream.ReadInt16(),
                4 => stream.ReadInt32(),
            });
        }
        
    }
}
