//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

using Syroot.BinaryData;

namespace RPFPackLib.Sections;

// 0xB7076B6245D35FB5
public class RPFFilePathJoaatHash : RPFSectionEntryBase
{
    /// <summary>
    /// Joaat, jenkins one-at-a-time hash
    /// </summary>
    public uint Hash { get; set; }

    public override void Read(ReadOnlyMemoryStream stream)
    {
        Hash = stream.ReadUInt32();
    }
}
