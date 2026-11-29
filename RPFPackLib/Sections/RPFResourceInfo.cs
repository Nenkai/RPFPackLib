//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

using Syroot.BinaryData;

namespace RPFPackLib.Sections;

/// <summary>
/// RSC8 file
/// </summary>
// 0xBA180AFB232D1B4B
public class RPFResourceInfo : RPFSectionEntryBase
{
    public ulong Bits;

    public ulong DecompressedSize { get; set; }
    public ulong CompressedOrRawSize { get; set; }
    public ulong FileOffset { get; set; }
    public RpfFileType FileType { get; set; }
    public byte IsCompressed { get; set; }

    public override void Read(ReadOnlyMemoryStream stream)
    {
        Bits = stream.ReadUInt64();
        DecompressedSize = (Bits & 0x7FFFFFF0) + ((Bits >> 32) & 0xFFFFFFF0);
        CompressedOrRawSize = stream.ReadUInt32() << 4;
        FileOffset = stream.ReadUInt32() << 4;
        FileType = (RpfFileType)stream.Read1Byte();
        IsCompressed = stream.Read1Byte();
    }
}
