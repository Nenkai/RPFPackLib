//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

using Syroot.BinaryData;

namespace RPFPackLib.Sections;

// 0xe0c12d7a5d4884c5
public class RPFFileChunkTable : RPFSectionEntryBase
{
    public uint ChunksOffset { get; set; }
    public ushort NumChunks { get; set; }
    public byte Unused_0x06 { get; set; }
    public byte ChunkType { get; set; }

    public List<RPFFileChunkBase> Chunks { get; set; } = [];

    public override void Read(ReadOnlyMemoryStream stream)
    {
        long basePos = stream.Position;

        ChunksOffset = stream.ReadUInt32();
        NumChunks = stream.ReadUInt16();
        Unused_0x06 = stream.Read1Byte();
        ChunkType = stream.Read1Byte(); // 2, 3, 4

        for (int i = 0; i < NumChunks; i++)
        {
            stream.Position = basePos + ChunksOffset + (i * 0x08);
            ulong bits = stream.ReadUInt64();

            RPFFileChunkBase? file = ChunkType switch
            {
                2 => new RPFFileChunk2(bits),
                3 => new RPFFileChunk3(bits),
                4 => new RPFFileChunk4(bits),
                _ => null,
            };

            Chunks.Add(file);
        }
    }
}

public class RPFFileChunk2 : RPFFileChunkBase
{
    public int DecompressedSize => (int)((_rawValue << 4) & 0xFFFFFF0);
    public int End => (int)((_rawValue >> 28) & 0xFFFFFF0);
    public byte PaddingBytes => (byte)((_rawValue >> 58) & 0b1111); // 4 bits
    public CompressionType CompressionType => (CompressionType)((_rawValue >> 62) & 0b11); // 2 bits

    public RPFFileChunk2(ulong value)
        : base(value) { }

    public override CompressionType GetCompressionType() => CompressionType;
    public override int GetDecompressedSize() => DecompressedSize;
    public override int GetCompressedOrRawSize() => End - PaddingBytes;
    public override int GetPaddingBytes() => PaddingBytes;
}

public class RPFFileChunk3 : RPFFileChunkBase
{
    public int DecompressedSize => 0x10000 - ((int)_rawValue & 0xFFFF); // 16 bits, inverted
    public int CompressedOrRawSize => 0x10000 - (((int)_rawValue >> 16) & 0xFFFF); // 16 bits, inverted
    public int PaddingBytes => (((int)_rawValue >> 16) & 0x0F); // 4 bits
    public CompressionType CompressionType => (CompressionType)((_rawValue >> 60) & 0b11); // 2 bits

    public RPFFileChunk3(ulong value)
        : base(value) { }

    public override CompressionType GetCompressionType() => CompressionType;
    public override int GetDecompressedSize() => DecompressedSize;
    public override int GetCompressedOrRawSize() => CompressedOrRawSize;
    public override int GetPaddingBytes() => PaddingBytes;
}

public class RPFFileChunk4 : RPFFileChunkBase
{
    public int DecompressedSize => (int)(_rawValue & 0xFFFFFFF) << 4; // 28 bits
    public int AlignedCompressedSize => (int)((_rawValue >> 24) & 0xFFFFFF0);
    public byte PaddingBytes => (byte)((_rawValue >> 52) & 0b1111); // 4 bits
    public CompressionType CompressionType => (CompressionType)((_rawValue >> 56) & 0b11); // 2 bits

    public RPFFileChunk4(ulong value)
        : base(value) { }

    public override CompressionType GetCompressionType() => CompressionType;
    public override int GetDecompressedSize() => DecompressedSize;
    public override int GetCompressedOrRawSize() => AlignedCompressedSize - PaddingBytes;
    public override int GetPaddingBytes() => PaddingBytes;
}

public abstract class RPFFileChunkBase
{
    protected ulong _rawValue;

    public RPFFileChunkBase(ulong value)
    {
        _rawValue = value;
    }

    public abstract CompressionType GetCompressionType();

    /// <summary>
    /// Normally never more than 0x10000.
    /// </summary>
    /// <returns></returns>
    public abstract int GetDecompressedSize();
    public abstract int GetCompressedOrRawSize();
    public abstract int GetPaddingBytes();
}

public enum CompressionType : byte
{
    None = 0,
    Deflate = 3,
}
