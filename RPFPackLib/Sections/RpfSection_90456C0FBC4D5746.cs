//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

using Syroot.BinaryData;

namespace RPFPackLib.Sections;

// 0x90456C0FBC4D5746
public class RpfSection_90456C0FBC4D5746 : RPFSectionEntryBase
{
    public ulong Value { get; set; }

    public override void Read(ReadOnlyMemoryStream stream)
    {
        Value = stream.ReadUInt64();
    }
}
