//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

namespace RPFPackLib.Crypto.TransformIT;

internal interface ITFITWhitebox
{
    static abstract byte[][] InputDecode { get; }
    static abstract uint[][] RoundsTable { get; }

    static abstract void Load(byte[][] inputDecode, uint[][] round);
    static abstract void LoadFromFiles(string inputDecodePath, string roundsTablePath);
}
