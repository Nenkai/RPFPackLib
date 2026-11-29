//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

using Syroot.BinaryData;

namespace RPFPackLib.Sections;

// 0xD07A10F04686160D
public class RPFFile_D07A10F04686160D : RPFSectionEntryBase
{
    public int[] Data { get; set; }

    public override void Read(ReadOnlyMemoryStream stream)
    {
        long basePos = stream.Position;

        uint dataOffset = stream.ReadUInt32();
        uint dataCount = stream.ReadUInt32();

        stream.Position = basePos + dataOffset;
        Data = stream.ReadInt32s((int)dataCount);
    }
}
