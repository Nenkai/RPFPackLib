//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

using Syroot.BinaryData;

namespace RPFPackLib.Sections;

// 0x4EAA16DD829995BC
public class RPFFileInfo2 : RPFSectionEntryBase
{
    public uint CompressedOrRawSize { get; set; }
    public uint FileOffset { get; set; }
    public uint DecompressedSize { get; set; }
    public RpfFileType FileType { get; set; }
    public bool IsCompressed { get; set; }

    public override void Read(ReadOnlyMemoryStream stream)
    {
        CompressedOrRawSize = stream.ReadUInt32() << 4;
        FileOffset = stream.ReadUInt32() << 4;
        DecompressedSize = stream.ReadUInt32();
        uint field_0x0C = stream.ReadUInt16();
        FileType = (RpfFileType)stream.ReadByte();
        IsCompressed = stream.ReadBoolean();
    }
}
