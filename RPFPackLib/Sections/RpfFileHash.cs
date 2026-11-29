//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

using Syroot.BinaryData;

namespace RPFPackLib.Sections;

// 0xB6F5BDB2C66DA2E9
public class RPFFileHash : RPFSectionEntryBase
{
    public ulong Value { get; set; }

    public override void Read(ReadOnlyMemoryStream stream)
    {
        Value = stream.ReadUInt64();
    }
}
