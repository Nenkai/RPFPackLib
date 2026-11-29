//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

using Syroot.BinaryData;

namespace RPFPackLib.Sections;

// 0x73BCB72DCE74F11F
public class RPFFilePathMurmur3Hash : RPFSectionEntryBase
{
    public ulong Hash { get; set; }

    public override void Read(ReadOnlyMemoryStream stream)
    {
        Hash = stream.ReadUInt64();
    }
}
