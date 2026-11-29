//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

namespace RPFPackLib;

public class RPFSection
{
    public ulong Hash { get; set; }
    public List<RPFSectionEntryBase> Entries { get; set; } = [];

    public int[]? FileIndexToEntryIndex { get; set; }

    public T? GetEntry<T>(int fileIndex) where T : RPFSectionEntryBase
    {
        int idx = FileIndexToEntryIndex is null ? fileIndex : fileIndex < FileIndexToEntryIndex.Length ? FileIndexToEntryIndex[fileIndex] : -1;

        return idx >= 0 && idx < Entries.Count ? (T)Entries[idx] : null;
    }
}

public abstract class RPFSectionEntryBase
{
    public abstract void Read(ReadOnlyMemoryStream stream);
}

public enum SectionType : ulong
{
    FileInfo = 0x33F70DFAF2C50989,
    ResourceFileInfo = 0xBA180AFB232D1B4B,
    FileInfo2 = 0x4EAA16DD829995BC,

    FilePathMurmur3Hash = 0x73BCB72DCE74F11F,
    FilePathJoaatHash = 0xB7076B6245D35FB5,

    FileCryptoParams = 0x286030A358A789FB,
    FileChunkTable = 0xE0C12D7A5D4884C5,
    File_D07A10F04686160D = 0xD07A10F04686160D, // Not used by the game
    File_97C27D974803FFEC = 0x97C27D974803FFEC,

    /// <summary>
    /// File contents hash. Hash algorithm unknown.
    /// </summary>
    FileHash = 0xB6F5BDB2C66DA2E9, // Trailing
    _90456C0FBC4D5746 = 0x90456C0FBC4D5746, // Trailing

    // RSA related. CryptoParams struct, verifies a file?
    // Uses key (*a1)->CryptoParams->KeyId << 32) | 0x5000000
    // Crypto params may hold the signature itself
    _A096526AC706B66B = 0xA096526AC706B66B, 

    _CBB68FF7B7078DB7 = 0xCBB68FF7B7078DB7, // File index? redirection?
    _5A9C2ED48D5E0959 = 0x5A9C2ED48D5E0959, // Linked to param 11?
    _C26722D233648AE7 = 0xC26722D233648AE7,

    // these are all used by sub_143EBA20
    _14DCDA113546FB3E = 0x14DCDA113546FB3E,
    _24555172AC4A2929 = 0x24555172AC4A2929,
    _65B2E5CB4E21119A = 0x65B2E5CB4E21119A,
    _F87F70B45142A585 = 0xF87F70B45142A585,
    _354D34A2F99040D1 = 0x354D34A2F99040D1,
    _EACDFB5A68C99445 = 0xEACDFB5A68C99445,
    _EA2E64902A50E4B8 = 0xEA2E64902A50E4B8,
}