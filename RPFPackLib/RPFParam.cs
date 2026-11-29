//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

namespace RPFPackLib;

public record RPFParamInfo(ushort Type, ushort Unk0x04, uint DataOffset);

public enum RpfParams
{
    TOCSectionsCryptoParam = 1,
    SignatureUnk = 2,
    UnkParam3 = 3, // Seems to load a file with RPFV9 magic?
    UnkParam4 = 4,
    Signature = 6,
    ResouceTypesTable = 9,
    UnkParam11 = 11,
    UnkParam12 = 12,
}
