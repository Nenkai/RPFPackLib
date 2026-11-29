//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

using Syroot.BinaryData;

namespace RPFPackLib.Sections;

// 0x33F70DFAF2C50989
public class RPFFileInfo : RPFSectionEntryBase
{
    private ulong _bits1;
    private ulong _bits2;
    private ulong _bits3;

    public ulong FileOffset => (_bits1 & 0xFF_FFFF_FFFF) << 4; // 0-39, 40 bits
    public RpfFileType FileType => (RpfFileType)((_bits1 >> 40) & 0xFF); // 40-47, 8 bits
    public byte IsCompressed => (byte)((_bits1 >> 48) & 0xFF); // 48-56, 8 bits

    public ulong CompressedOrRawSize => (_bits2 & 0xFF_FFFF_FFFF) << 4; // 0-39
    public ulong DecompressedSize => _bits3 & 0xFF_FFFF_FFFF; // 0-39

    public override void Read(ReadOnlyMemoryStream stream)
    {
        _bits1 = stream.ReadUInt64();
        _bits2 = stream.ReadUInt64();
        _bits3 = stream.ReadUInt64();
    }
}
