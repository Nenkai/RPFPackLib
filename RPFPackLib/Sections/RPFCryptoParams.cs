//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

using RPFPackLib.Crypto;

using Syroot.BinaryData;

namespace RPFPackLib.Sections;

// 0x286030A358A789FBLL
public class RPFCryptoParams : RPFSectionEntryBase
{
    public CryptoParams CryptoParams { get; set; }

    public RpfCryptoZones Zones { get; set; } = new();
    public ulong Flags { get; set; }

    public byte CompressMode => (byte)(Flags & 0b111);

    public override void Read(ReadOnlyMemoryStream stream)
    {
        int keyId = stream.ReadInt32();
        short kind = stream.ReadInt16();
        byte[] iv = stream.ReadBytes(0x10);
        CryptoParams = new CryptoParams(keyId, kind, iv);

        ulong field_0x16 = stream.ReadUInt16();
        Zones.Read(stream);

        Flags = stream.ReadUInt64();
    }
}

public class RpfCryptoZones
{
    public ulong EncryptedHeadLength { get; set; }
    public ulong EncryptedBodyLength { get; set; }
    public ulong IgnoredBodyLength { get; set; }
    public ulong EncryptedTailLength { get; set; }

    public void Read(ReadOnlyMemoryStream stream)
    {
        EncryptedHeadLength = stream.ReadUInt64();
        EncryptedBodyLength = stream.ReadUInt64();
        IgnoredBodyLength = stream.ReadUInt64();
        EncryptedTailLength = stream.ReadUInt64();
    }
}