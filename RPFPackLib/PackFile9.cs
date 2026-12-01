//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

using CommunityToolkit.HighPerformance;
using CommunityToolkit.HighPerformance.Buffers;

using Microsoft.Extensions.Logging;

using NenTools.IO.Streams;
using NenTools.Utils;

using RPFPackLib.Crypto;
using RPFPackLib.Hashes;
using RPFPackLib.Sections;

using Syroot.BinaryData;

using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.IO.Compression;
using System.Security.Cryptography;

namespace RPFPackLib;

/// <summary>
/// (IDisposable object)
/// </summary>
public class PackFile9 : IDisposable
{
    public static uint MAGIC => BinaryPrimitives.ReadUInt32BigEndian("RPF9"u8);

    private readonly ILoggerFactory? _loggerFactory;
    private readonly ILogger? _logger;

    public uint FileSize { get; set; }
    public uint TocSize { get; set; }
    public ulong UnkHash { get; set; }
    public uint ParamsDataSize { get; set; }
    public uint NumFiles { get; set; }
    public uint CityHash32 { get; set; }
    public byte SectionEntryIndexSize { get; set; }
    public byte Flags { get; set; }
    public bool CryptoBit { get; set; }
    public byte CryptoMode { get; set; }
    public uint ResourcesTypesTableSize { get; set; }

    public Dictionary<int, RPFParamInfo> Params { get; set; } = [];
    public Dictionary<SectionType, RPFSection> FileSections { get; set; } = [];

    public byte[] Header { get; set; }
    public RpfTocOffsets TocOffsets { get; set; }

    private Stream _stream;
    private long _baseOffset;

    private PackFile9(Stream stream, ILoggerFactory? loggerFactory = null)
    {
        _baseOffset = stream.Position;
        _stream = stream;

        _loggerFactory = loggerFactory;
        if (loggerFactory is not null)
            _logger = loggerFactory.CreateLogger<PackFile9>();
    }

    public static PackFile9 Open(string file, ILoggerFactory? loggerFactory = null)
    {
        var fs = File.OpenRead(file);

        var packFile = new PackFile9(fs, loggerFactory);
        packFile.OpenInternal(fs);

        return packFile;
    }

    public static PackFile9 Open(Stream stream, ILoggerFactory? loggerFactory = null)
    {
        var packFile = new PackFile9(stream, loggerFactory);
        packFile.OpenInternal(stream);

        return packFile;
    }

    public void ExtractAll(string outputDir)
    {
        Directory.CreateDirectory(outputDir);

        for (int i = 0; i < NumFiles; i++)
        {
            ulong hash = GetFileMurmur3PathHash(i);
            RpfFileType fileType = GetFileType(i);
            string extension = fileType.GetExtensionString();

            if (GetFileType(i) == RpfFileType.Rpf)
            {
                if (!StringDatabase.Strings.TryGetValue(hash, out string? dir))
                    dir = $"{hash:X16}.{extension}";

                using var ms = new MemoryStream((int)GetFileDecompressedSize(i));
                ExtractFile(i, ms, dir);
                ms.Position = 0;

                _logger?.LogInformation("Loading nested rpf '{}'..", dir);

                using var nested = PackFile9.Open(ms, _loggerFactory);
                nested.ExtractAll(Path.Combine(outputDir, dir));
            }
            else
            {
                if (!StringDatabase.Strings.TryGetValue(hash, out string? file))
                    file = $"{hash:X16}";

                if (!string.IsNullOrWhiteSpace(extension))
                    file += $".{extension}";

                string outPath = Path.Combine(outputDir, file);
                Directory.CreateDirectory(Path.GetDirectoryName(outPath)!);

                using var fs = File.Create(outPath);
                ExtractFile(i, fs, file);
            }
        }
    }

    /// <summary>
    /// Extracts a file by file index.
    /// </summary>
    /// <param name="index"></param>
    /// <param name="output"></param>
    /// <exception cref="ArgumentException"></exception>
    public void ExtractFile(int index, Stream output, string logName = "")
    {
        long fileOffset = GetFileOffset(index);
        long fileSize = GetFileSize(index);
        long decompressedSize = GetFileDecompressedSize(index);
        bool isCompressed = GetFileIsCompressed(index); // If FileChunk table is present, file is compressed either way.
        RpfFileType fileType = GetFileType(index);

        // RSC8 file?
        bool isResource = GetSectionEntry(SectionType.ResourceFileInfo, index, out RPFResourceInfo? ResourceInfo);
        long headerSkip = isResource ? 16 : 0;

        RPFFileChunkTable? chunkTable = GetFileChunkTable(index);
        RPFCryptoParams? crypto = GetFileCryptoParams(index);

        List<string> str = [];
        str.Add(fileType.ToString());
        if (isResource)
            str.Add("Resource");

        if (isCompressed)
            str.Add("Compressed");

        if (chunkTable is not null)
            str.Add("Z-Chunked");

        if (crypto is not null)
            str.Add("Encrypted");

        if (_logger?.IsEnabled(LogLevel.Information) == true)
        {
            _logger?.LogInformation("Extracting {} @ 0x{:X} (size: 0x{:X}{})",
                logName,
                fileOffset,
                decompressedSize,
                str.Count > 0 ? $" {string.Join($", ", str)}" : "");
        }

        RpfZoneCryptoContext? decryptor = null;
        if (crypto is not null)
        {
            bool useCompressedSpan = (crypto.Flags & 4) != 0;
            long span = useCompressedSpan ? fileSize : decompressedSize;
            decryptor = new RpfZoneCryptoContext(crypto.CryptoParams, crypto.Zones, span);
        }

        if (chunkTable is not null)
            ExtractChunked(chunkTable, fileOffset + headerSkip, decompressedSize - headerSkip, decryptor, output);
        else if (isCompressed)
            ExtractWholeStream(fileOffset + headerSkip, fileSize, decompressedSize - headerSkip, isCompressed, decryptor, output);
        else
            ExtractRaw(fileOffset + headerSkip, decompressedSize - headerSkip, decryptor, output);

        if (isResource)
        {
            _logger?.LogDebug("Filling resource header.");

            // This is what the game does. Not sure if accurate.
            // We skipped 0x10. Write it
            output.Position = 0;
            output.Write("8CSR"u8);
            output.WriteUInt32((uint)(((ResourceInfo!.Bits >> 4) & 0x0F) + (ResourceInfo.Bits << 4) + 0x1F00));
            output.WriteUInt64(ResourceInfo!.Bits);

            // These two at 0x10 to 0x18 are also written.
            // Not sure if entirely accurate so.. skip these
            //output.WriteUInt64((uint)ResourceInfo.CompressedOrRawSize);
            // *(_QWORD *)(a3 + 0x18) = a1->RpfEntry->volatile___int6430;
        }
    }

    private bool GetSectionEntry<T>(SectionType sectionType, int entryIndex, [NotNullWhen(true)] out T? entry) where T : RPFSectionEntryBase
    {
        entry = null;

        if (FileSections.TryGetValue(sectionType, out RPFSection? rpfSection))
        {
            entry = rpfSection.GetEntry<T>(entryIndex);
            return entry is not null;
        }

        return false;
    }

    /// <summary>
    /// Returns the file offset of a file in this rpf.
    /// </summary>
    /// <param name="fileIndex"></param>
    /// <returns></returns>
    public long GetFileOffset(int fileIndex)
    {
        if (GetSectionEntry(SectionType.ResourceFileInfo, fileIndex, out RPFResourceInfo? entry))
            return (long)entry.FileOffset;

        if (GetSectionEntry(SectionType.FileInfo, fileIndex, out RPFFileInfo? entry2))
            return (long)entry2.FileOffset;

        if (GetSectionEntry(SectionType.FileInfo2, fileIndex, out RPFFileInfo2? entry3))
            return entry3.FileOffset;

        throw new FileNotFoundException($"{nameof(GetFileOffset)}: File not found with index {fileIndex}.");
    }

    /// <summary>
    /// Returns the raw/compressed file size of a file in this rpf.
    /// </summary>
    /// <param name="fileIndex"></param>
    /// <returns></returns>
    public long GetFileSize(int fileIndex)
    {
        if (GetSectionEntry(SectionType.ResourceFileInfo, fileIndex, out RPFResourceInfo? entry))
            return (long)entry.CompressedOrRawSize;

        if (GetSectionEntry(SectionType.FileInfo, fileIndex, out RPFFileInfo? entry2))
            return (long)entry2.CompressedOrRawSize;

        if (GetSectionEntry(SectionType.FileInfo2, fileIndex, out RPFFileInfo2? entry3))
            return entry3.CompressedOrRawSize;

        throw new FileNotFoundException($"{nameof(GetFileSize)}: File not found with index {fileIndex}.");
    }

    /// <summary>
    /// Returns the decompressed size of a file in this rpf.
    /// </summary>
    /// <param name="fileIndex"></param>
    /// <returns></returns>
    public long GetFileDecompressedSize(int fileIndex)
    {
        if (GetSectionEntry(SectionType.ResourceFileInfo, fileIndex, out RPFResourceInfo? entry))
            return (long)entry.DecompressedSize;

        if (GetSectionEntry(SectionType.FileInfo, fileIndex, out RPFFileInfo? entry2))
            return (long)entry2.DecompressedSize;

        if (GetSectionEntry(SectionType.FileInfo2, fileIndex, out RPFFileInfo2? entry3))
            return entry3.DecompressedSize;

        throw new FileNotFoundException($"{nameof(GetFileDecompressedSize)}: File not found with index {fileIndex}.");
    }

    /// <summary>
    /// Returns the file type of a file by file index
    /// </summary>
    /// <param name="fileIndex"></param>
    /// <returns></returns>
    public RpfFileType GetFileType(int fileIndex)
    {
        if (GetSectionEntry(SectionType.ResourceFileInfo, fileIndex, out RPFResourceInfo? entry))
            return entry.FileType;

        if (GetSectionEntry(SectionType.FileInfo, fileIndex, out RPFFileInfo? entry2))
            return entry2.FileType;

        if (GetSectionEntry(SectionType.FileInfo2, fileIndex, out RPFFileInfo2? entry3))
            return entry3.FileType;

        throw new FileNotFoundException($"{nameof(GetFileType)}: File not found with index {fileIndex}.");
    }

    /// <summary>
    /// Returns whether a file is compressed. Note that if <see cref="RPFFileChunkTable"/> is present for a file, then it is compressed anyway.
    /// </summary>
    /// <param name="fileIndex"></param>
    /// <returns></returns>
    public bool GetFileIsCompressed(int fileIndex)
    {
        if (GetSectionEntry(SectionType.ResourceFileInfo, fileIndex, out RPFResourceInfo? entry))
            return entry.IsCompressed == 1;

        if (GetSectionEntry(SectionType.FileInfo, fileIndex, out RPFFileInfo? entry2))
            return entry2.IsCompressed == 1;

        if (GetSectionEntry(SectionType.FileInfo2, fileIndex, out RPFFileInfo2? entry3))
            return entry3.IsCompressed;

        throw new FileNotFoundException($"{nameof(GetFileIsCompressed)}: File not found with index {fileIndex}.");
    }

    /// <summary>
    /// Gets the joaat hash for a file's path if available.
    /// </summary>
    /// <param name="fileIndex"></param>
    /// <returns>0 if not found.</returns>
    public uint GetFileJoaatPathHash(int fileIndex)
    {
        if (GetSectionEntry(SectionType.FilePathJoaatHash, fileIndex, out RPFFilePathJoaatHash? entry))
            return entry.Hash;

        return 0;
    }

    /// <summary>
    /// Gets the murmur3 64bit path hash of a file.
    /// </summary>
    /// <param name="fileIndex"></param>
    /// <returns>0 if not found.</returns>
    public ulong GetFileMurmur3PathHash(int fileIndex)
    {
        if (GetSectionEntry(SectionType.FilePathMurmur3Hash, fileIndex, out RPFFilePathMurmur3Hash? entry))
            return entry.Hash;

        return 0;
    }

    /// <summary>
    /// Gets the chunk table for a file if available.
    /// </summary>
    /// <param name="fileIndex"></param>
    /// <returns></returns>
    public RPFFileChunkTable? GetFileChunkTable(int fileIndex)
    {
        if (GetSectionEntry(SectionType.FileChunkTable, fileIndex, out RPFFileChunkTable? entry))
            return entry;

        return null;
    }

    /// <summary>
    /// Gets the crypto params for a file if available.
    /// </summary>
    /// <param name="fileIndex"></param>
    /// <returns></returns>
    public RPFCryptoParams? GetFileCryptoParams(int fileIndex)
    {
        if (GetSectionEntry(SectionType.FileCryptoParams, fileIndex, out RPFCryptoParams? entry))
            return entry;

        return null;
    }

    private void OpenInternal(Stream stream)
    {
        ulong baseOffset = (ulong)stream.Position;

        // Read initial header
        using var bs = new SmartBinaryStream(stream, leaveOpen: true);
        uint magic = bs.ReadUInt32();
        FileSize = bs.ReadUInt32();
        TocSize = bs.ReadUInt32();
        uint unk0x0C = bs.ReadUInt32();

        if (magic != MAGIC)
            throw new InvalidDataException("Not a RPF9 file.");

        bs.Position = (long)baseOffset;
        Header = bs.ReadBytes((int)FileSize);
        ReadOnlyMemoryStream tocStream = new ReadOnlyMemoryStream(Header);

        tocStream.Position = 0x10;
        UnkHash = tocStream.ReadUInt64(); // Hash of something in the header or all contents? RSA check excludes this.
        ushort unk0x18 = tocStream.ReadUInt16();
        ushort numParams = tocStream.ReadUInt16();
        ParamsDataSize = tocStream.ReadUInt32();
        ushort totalSectionCount = tocStream.ReadUInt16();
        ushort numTrailingSections = tocStream.ReadUInt16();
        NumFiles = tocStream.ReadUInt32();
        CityHash32 = tocStream.ReadUInt32();
        SectionEntryIndexSize = tocStream.Read1Byte(); // 1, 2 or 4.
        Flags = tocStream.Read1Byte();
        byte cryptoFlags = tocStream.Read1Byte();
        tocStream.Position += 1;
        ResourcesTypesTableSize = tocStream.ReadUInt32();

        CryptoBit = (cryptoFlags & 1) == 1;
        CryptoMode = (byte)(cryptoFlags >> 1);

        TocOffsets = ComputeRpfTocOffsets(0, numParams, ParamsDataSize, totalSectionCount, numTrailingSections, NumFiles, SectionEntryIndexSize, (byte)(Flags & 1));
        ComputeGlobalOffsets(TocOffsets, numTrailingSections, 0);

        DecryptParamTable(numParams, ParamsDataSize, ResourcesTypesTableSize);
        ReadParams(tocStream, numParams);

        // Signature check happens before the actual entries are decrypted
        if (!VerifySignatureIfNeeded(tocStream))
            _logger?.LogError("Header signature verification failed!");
        else
            _logger?.LogDebug("Header signature verified successfully.");

        DecryptSections(tocStream);

#if DEBUG
        File.WriteAllBytes("header.bin", Header);
#endif

        VerifyResouceTypeHashes(tocStream);

        ReadSections(tocStream, totalSectionCount, numTrailingSections);

        if (!StringDatabase.Initted)
        {
            StringDatabase.Load();
            _logger?.LogInformation("Loaded string/hash database with {} entries.", StringDatabase.Strings.Count);
        }
    }

    /// <summary>
    /// Read all sections, after they've been decrypted
    /// </summary>
    /// <param name="tocStream"></param>
    /// <param name="totalSectionCount"></param>
    /// <param name="numTrailingSections"></param>
    private void ReadSections(ReadOnlyMemoryStream tocStream, ushort totalSectionCount, ushort numTrailingSections)
    {
        int numSectionsWithIndices = totalSectionCount - numTrailingSections;

        // From now on we can start reading the entries
        for (int i = 0; i < totalSectionCount; i++)
        {
            tocStream.Position = (int)TocOffsets.SectionInfosOffset + (i * 0x18);
            ulong sectionHash = tocStream.ReadUInt64();
            uint numSubEntries = tocStream.ReadUInt32();
            uint offset = tocStream.ReadUInt32();
            ushort subStrideSize = tocStream.ReadUInt16();
            ushort unk0x12 = tocStream.ReadUInt16();
            uint pad = tocStream.ReadUInt32();

            // Accurate
            ulong entriesOffset = i >= numSectionsWithIndices ? TocOffsets.TrailingSectionEntriesOffset : TocOffsets.SectionEntriesOffset;

            var section = new RPFSection() { Hash = sectionHash };
            if (i < numSectionsWithIndices)
                section.FileIndexToEntryIndex = ReadFileToEntryMap(tocStream, i, totalSectionCount, numTrailingSections);

            for (int j = 0; j < numSubEntries; j++)
            {
                tocStream.Position = (int)entriesOffset + offset + (subStrideSize * j);

                RPFSectionEntryBase? entry = sectionHash switch
                {
                    (ulong)SectionType.FileInfo => new RPFFileInfo(),
                    (ulong)SectionType.ResourceFileInfo => new RPFResourceInfo(),

                    (ulong)SectionType.FilePathMurmur3Hash => new RPFFilePathMurmur3Hash(),
                    (ulong)SectionType.FilePathJoaatHash => new RPFFilePathJoaatHash(),

                    (ulong)SectionType.FileCryptoParams => new RPFCryptoParams(),
                    (ulong)SectionType.FileChunkTable => new RPFFileChunkTable(),

                    (ulong)SectionType.File_D07A10F04686160D => new RPFFile_D07A10F04686160D(),
                    (ulong)SectionType.File_97C27D974803FFEC => new RPFFile_97C27D974803FFEC(), // May require param 4 for index size?

                    // Trailing
                    (ulong)SectionType.FileHash => new RPFFileHash(),
                    (ulong)SectionType._90456C0FBC4D5746 => new RpfSection_90456C0FBC4D5746(),

                    /* TODOs
                       0x4EAA16DD829995BC
                       0xA096526AC706B66B
                       0xCBB68FF7B7078DB7
                       0x5A9C2ED48D5E0959
                       0xC26722D233648AE7

                       // These seem to be checked for the same general purpose in a very specific function
                       0xEACDFB5A68C99445,
                       0xEA2E64902A50E4B8,
                       0x14DCDA113546FB3E,
                       0x24555172AC4A2929,
                       0x65B2E5CB4E21119A,
                       0x354D34A2F99040D1,
                     */
                    _ => null,
                };

                if (entry is null)
                    _logger?.LogWarning("Unknown section hash 0x{:X16}", sectionHash);

                entry?.Read(tocStream);
                section.Entries.Add(entry);
            }

            FileSections.Add((SectionType)sectionHash, section);
        }
    }

    /// <summary>
    /// Verifies the header RSA signature.
    /// </summary>
    /// <param name="tocStream"></param>
    /// <returns></returns>
    private bool VerifySignatureIfNeeded(ReadOnlyMemoryStream tocStream)
    {
        if (Params.TryGetValue((int)RpfParams.Signature, out RPFParamInfo? signatureParam))
        {
            _logger?.LogDebug("Verifying header signature...");
            return VerifySignatureWithParam(tocStream, signatureParam);
        }
        else if (Params.TryGetValue((int)RpfParams.SignatureUnk, out signatureParam))
        {
            _logger?.LogWarning("Found signature param 2. Not supported, skipping for now");

            // TODO
            return false;
        }

        return false;
    }

    /// <summary>
    /// Reads all the pack file parameters.
    /// </summary>
    /// <param name="tocStream"></param>
    /// <param name="numParams"></param>
    private void ReadParams(ReadOnlyMemoryStream tocStream, ushort numParams)
    {
        tocStream.Position = (long)TocOffsets.ParamsOffset;
        for (int i = 0; i < numParams; i++)
        {
            ushort id = tocStream.ReadUInt16();
            ushort unk = tocStream.ReadUInt16();
            uint dataOffset = tocStream.ReadUInt32();
            Params.Add(id, new RPFParamInfo(id, unk, dataOffset));
        }
    }

    /// <summary>
    /// Decrypts all the file sections.
    /// </summary>
    /// <param name="tocStream"></param>
    private void DecryptSections(ReadOnlyMemoryStream tocStream)
    {
        _logger?.LogInformation("Decrypting file sections...");

        if (Params.TryGetValue((int)RpfParams.TOCSectionsCryptoParam, out RPFParamInfo? tocSectionsCryptoParam))
        {
            tocStream.Position = ((int)(TocOffsets.ParamDataOffset + tocSectionsCryptoParam.DataOffset));

            int keyId = tocStream.ReadInt32();
            short kind = tocStream.ReadInt16();
            byte[] iv = tocStream.ReadBytes(0x10);
            CryptoParams entryCryptoParams = new CryptoParams(keyId, kind, iv);

            var resourcesTypesTable = GetResourcesTypesTableRange();
            var sectionInfosRange = GetSectionInfosRange();

            Span<byte> cipherText = Header.AsSpan(resourcesTypesTable.Offset, resourcesTypesTable.Size + sectionInfosRange.Size);
            Decrypt(cipherText, entryCryptoParams);

            if (TocOffsets.TrailingIndicesOffset != 0)
            {
                cipherText = Header.AsSpan((int)TocOffsets.TrailingIndicesOffset, (int)FileSize - (int)TocSize);
                Decrypt(cipherText, entryCryptoParams);
            }
        }
    }

    private void VerifyResouceTypeHashes(ReadOnlyMemoryStream tocStream)
    {
        _logger?.LogDebug("Verifying resource type hash...");

        if ((Flags & 0x08) != 0)
        {
            if (Params.TryGetValue((int)RpfParams.ResouceTypesTable, out RPFParamInfo? cityHashParam))
            {
                tocStream.Position = ((int)(TocOffsets.ParamDataOffset + cityHashParam.DataOffset));
                byte size = tocStream.Read1Byte();

                uint computedHash = RpfResourceTypesVerifier.GetHash(Header.AsSpan((int)tocStream.Position, size));
                if (computedHash != CityHash32)
                    _logger?.LogWarning("Unable to verify resources table hash");
                else
                    _logger?.LogInformation("Resource type hashes OK.");
            }
        }
    }

    private (int Offset, int Size) GetResourcesTypesTableRange()
    {
        int offset = (int)TocOffsets.ParamDataOffset + (int)ParamsDataSize - (int)ResourcesTypesTableSize;
        return (offset, (int)ResourcesTypesTableSize);
    }

    private (int Offset, int Size) GetSectionInfosRange()
    {
        int offset = 0x40 + GetAlignedParamsSize(Params.Count) + (int)ParamsDataSize;
        return (offset, (int)TocSize - offset);
    }

    private int GetAlignedParamsSize(int numParams) => (int)MathUtils.AlignValue((uint)(numParams * 8), 0x10);

    /// <summary>
    /// Verifies the header signature with the specified signature parameters.
    /// </summary>
    /// <param name="tocStream"></param>
    /// <param name="signatureParam"></param>
    /// <returns></returns>
    private bool VerifySignatureWithParam(ReadOnlyMemoryStream tocStream, RPFParamInfo? signatureParam)
    {
        const int SignatureLength = 0x100;

        // TODO: Figure out what we're doing wrong
        // They use wolfssl like so:
        // wc_SignatureVerifyHash(6u, 3, hash, hashSize, signature, signatureSize, *v8, 0x20B0u);

        // [0, 0x10)                                  <- main header
        // [0x18, signatureStart)                     <- 0x10..0x18 is because it's a hash of.. something
        // [signatureEnd, TocSize)                    <- signature is skipped for obvious reasons
        // [TrailingIndicesOffset, +FileSize-TocSize) <- only if the file has data after the TOC

        tocStream.Position = ((int)(TocOffsets.ParamDataOffset + signatureParam.DataOffset));
        ushort hashAlgo = tocStream.ReadUInt16(); // 1 = Sha256
        ushort keyIndex = tocStream.ReadUInt16();

        // Technically this is a separate keyset store consisting of only one key: the signature with id (1 << 32) | 0x5000000
        if (!CryptoKeysetStore.Keysets.TryGetValue((5, keyIndex), out CryptoKeyset? publicKey))
        {
            _logger?.LogError("Could not find keyset type 5 with id {} for header rsa/sha check, will not be checked", keyIndex);
            return false;
        }

        long signatureOffset = tocStream.Position;
        byte[] signature = tocStream.ReadBytes(SignatureLength);

        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        sha.AppendData(Header.AsSpan(0, 0x10));
        sha.AppendData(Header.AsSpan(0x18, (int)signatureOffset - 0x18));

        int signatureEnd = (int)signatureOffset + SignatureLength;
        sha.AppendData(Header.AsSpan(signatureEnd, (int)TocSize - signatureEnd));

        int tailLength = (int)(FileSize - TocSize);
        if (tailLength != 0)
        {
            int tailStart = (int)TocOffsets.TrailingIndicesOffset;
            tailLength = Math.Min(tailLength, Header.Length - tailStart);
            sha.AppendData(Header.AsSpan(tailStart, tailLength));
        }

        byte[] hash = sha.GetHashAndReset();

        using RSA rsa = RSA.Create();
        rsa.ImportSubjectPublicKeyInfo(publicKey.Data, out _);
        return rsa.VerifyData(hash, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1); // Not .VerifyHash!
    }

    /// <summary>
    /// Decrypts the pack file's parameter table.
    /// </summary>
    /// <param name="numParams"></param>
    /// <param name="paramDataTable"></param>
    /// <param name="encryptedNameTableSize"></param>
    private void DecryptParamTable(ushort numParams, uint paramDataTable, uint encryptedNameTableSize)
    {
        _logger?.LogDebug("Decrypting param table...");

        CryptoParams? cryptoParams = CryptoParamsTable.GetCryptoParams(CryptoMode);
        if (CryptoBit)
        {
            // The engine normally takes "request ranges" for decryption, without changing the context
            // Since it only creates one context, we have to read it in one go
            // We are effectively processing two ranges here
            // FirstSectionAddress.. & NameTableAddress..

            uint paramTableAligned = MathUtils.AlignValue((uint)(numParams * 0x08), 0x10);
            int encSize = (int)(paramTableAligned + (paramDataTable - encryptedNameTableSize));

            Decrypt(Header.AsSpan((int)TocOffsets.ParamsOffset, encSize), cryptoParams);
        }
        else
        {
            // One range
            uint paramTableAligned = MathUtils.AlignValue((uint)(numParams * 0x08), 0x10);
            int encSize = (int)(paramTableAligned + paramDataTable);

            Decrypt(Header.AsSpan((int)TocOffsets.ParamsOffset, encSize), cryptoParams);
        }
    }

    /// <summary>
    /// Computes all the toc offsets.
    /// </summary>
    /// <returns></returns>
    private static RpfTocOffsets ComputeRpfTocOffsets(
        ulong baseOffset,
        uint numParams,
        uint paramDataSize,
        uint numTotalEntries,
        uint numTrailingSections,
        uint numFiles,
        uint sectionEntryIndexSize,
        byte flag)
    {
        ulong paramsOffsetMask = flag == 0 ? ~3UL : ~15UL;
        ulong paramsOffsetAdjustment = flag == 0 ? 3UL : 15UL;

        ulong alignmentMask = (8UL * ~(ulong)flag) | 0xFFFFFFFFFFFFFFF0UL;

        var o = new RpfTocOffsets();
        o.ParamsOffset = paramsOffsetMask & (baseOffset + paramsOffsetAdjustment + 0x40);
        o.ParamDataOffset = alignmentMask & (o.ParamsOffset + 8UL * numParams + 8UL * flag + 7);
        o.SectionInfosOffset = alignmentMask & (o.ParamDataOffset + paramDataSize + 8UL * flag + 7);
        o.SectionEntryIndicesOffset = MathUtils.AlignValue(o.SectionInfosOffset + 24UL * numTotalEntries, sectionEntryIndexSize);
        o.SectionEntriesOffset = MathUtils.AlignValue(o.SectionEntryIndicesOffset + (ulong)sectionEntryIndexSize * numFiles * (numTotalEntries - numTrailingSections), 8);
        o.TrailingIndicesOffset = MathUtils.AlignValue(o.SectionEntriesOffset, 16);

        return o;
    }

    private static ulong ComputeGlobalRegionLayout(out ulong indexTable, out ulong entries, ulong baseOffset, int numGlobal, uint numFiles, uint indexSize)
    {
        indexTable = (baseOffset + indexSize - 1) & ~(ulong)(indexSize - 1);
        entries = (indexTable + indexSize * numFiles * (ulong)numGlobal + 7) & ~7UL;
        return (entries + 15) & ~15UL; // third value, unused by the caller
    }

    private void ComputeGlobalOffsets(RpfTocOffsets offsets, ushort numGlobal, ulong baseOffset)
    {
        ComputeGlobalRegionLayout(out ulong indexTable, out ulong entries, TocSize, numGlobal, NumFiles, SectionEntryIndexSize);
        offsets.TrailingIndicesOffset = indexTable;
        offsets.TrailingSectionEntriesOffset = entries;
    }

    private int[] ReadFileToEntryMap(ReadOnlyMemoryStream s, int sectionIdx, int totalSectionCount, int numTrailing)
    {
        int numMain = totalSectionCount - numTrailing;
        bool trailing = sectionIdx >= numMain;

        long tableBase = (long)(trailing ? TocOffsets.TrailingIndicesOffset : TocOffsets.SectionEntryIndicesOffset);
        int column = trailing ? sectionIdx - numMain : sectionIdx;
        int numColumns = trailing ? numTrailing : numMain;
        int indexSize = SectionEntryIndexSize;

        var fileIndexToEntryIndexMap = new int[NumFiles];
        for (int fileIndex = 0; fileIndex < NumFiles; fileIndex++)
        {
            long indexOffset = column + (long)numColumns * fileIndex;
            s.Position = tableBase + indexOffset * indexSize;

            switch (indexSize)
            {
                case 1:
                    {
                        byte value = s.Read1Byte();
                        fileIndexToEntryIndexMap[fileIndex] = value == 0xFF ? -1 : value;
                    }
                    break;
                case 2:
                    {
                        ushort value = (ushort)s.ReadInt16();
                        fileIndexToEntryIndexMap[fileIndex] = value == 0xFFFF ? -1 : value;
                    }
                    break;
                case 4:
                    fileIndexToEntryIndexMap[fileIndex] = s.ReadInt32();
                    break;

            }
        }
        return fileIndexToEntryIndexMap;
    }

    /// <summary>
    /// Decrypts the specified header input.
    /// </summary>
    /// <param name="input"></param>
    /// <param name="cryptoParams"></param>
    private void Decrypt(Span<byte> input, CryptoParams cryptoParams)
    {
        var ctx = RpfCryptoContext.CreateContext(cryptoParams);
        ctx.Cryptor.TransformBlock(input, input);
    }

    private void ExtractChunked(RPFFileChunkTable table, long fileStart, long decompSize, RpfZoneCryptoContext? decryptor, Stream output)
    {
        long chunkOffset = 0;
        long written = 0;

        for (int i = 0; i < table.Chunks.Count; i++)
        {
            RPFFileChunkBase chunk = table.Chunks[i];

            int compressedSize = chunk.GetCompressedOrRawSize();
            int paddingBytes = chunk.GetPaddingBytes();
            int compressedAlignedSize = compressedSize + paddingBytes;
            int decompressedSize = chunk.GetDecompressedSize();

            using var inBuf = MemoryOwner<byte>.Allocate(compressedAlignedSize);
            using var outBuf = MemoryOwner<byte>.Allocate(decompressedSize);
            
            _stream.Position = _baseOffset + fileStart + chunkOffset;
            _stream.ReadExactly(inBuf.Span);

            decryptor?.Decrypt(inBuf.Span);

            DecompressChunk(chunk, i, inBuf.Memory[..compressedSize], outBuf.Memory);

            int numToWrite = decompressedSize;
            if (decompSize > 0)
                numToWrite = (int)Math.Min(numToWrite, decompSize - written);

            output.Write(outBuf.Span[..numToWrite]);
            written += numToWrite;
            
            chunkOffset += compressedAlignedSize;

            if (decompSize > 0 && written >= decompSize)
                break;
        }
    }

    private void ExtractWholeStream(long fileStart, long compressedSize, long decompSize, bool isCompressed, RpfZoneCryptoContext? decryptor, Stream output)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent((int)compressedSize);
        Memory<byte> slice = buffer.AsMemory(0, (int)compressedSize);

        _stream.Position = _baseOffset + fileStart;
        _stream.ReadExactly(slice.Span);
        decryptor?.Decrypt(slice.Span);

        if (isCompressed)
        {
            // NOTE: This part of code does NOT have a zlib header.
            // Therefore we use DeflateStream. Important!!

            using var ms = new ReadOnlyMemoryStream(buffer);
            using var z = new DeflateStream(ms, CompressionMode.Decompress);
            z.CopyStreamRange(output, (uint)decompSize);
        }

        ArrayPool<byte>.Shared.Return(buffer);
    }

    private void ExtractRaw(long fileStart, long decompSize, RpfZoneCryptoContext? decryptor, Stream output)
    {
        using var buffer = MemoryOwner<byte>.Allocate(0x10000);

        long offset = 0;
        while (offset < decompSize)
        {
            int written = (int)Math.Min(decompSize - offset, 0x10000);
            int read = decryptor is null ? written : (written + 15) & ~15;

            _stream.Position = _baseOffset + fileStart + offset;
            Span<byte> slice = buffer.Span.Slice(0, read);

            _stream.ReadExactly(slice);
            decryptor?.Decrypt(slice);

            output.Write(slice.Slice(0, written));
            offset += written;
        }
    }

    /// <summary>
    /// Decompresses a chunk (if compressed).
    /// </summary>
    /// <param name="chunk"></param>
    /// <param name="chunkIndex"></param>
    /// <param name="inputBuffer">Input buffer</param>
    /// <param name="outputBuffer">Output buffer</param>
    /// <exception cref="NotSupportedException"></exception>
    private static void DecompressChunk(RPFFileChunkBase chunk, int chunkIndex, Memory<byte> inputBuffer, Memory<byte> outputBuffer)
    {
        switch (chunk.GetCompressionType())
        {
            case CompressionType.None:
                inputBuffer.CopyTo(outputBuffer);
                break;

            case CompressionType.Deflate:
                {
                    using var spanStream = new ReadOnlyMemoryStream(inputBuffer);
                    using var zlibStream = new ZLibStream(spanStream, CompressionMode.Decompress);
                    zlibStream.ReadExactly(outputBuffer.Span);
                }
                break;

            default:
                throw new NotSupportedException($"Chunk {chunkIndex}: Compression '{chunk.GetCompressionType()}' is not implemented.");
        }
    }


    public void Dispose()
    {
        GC.SuppressFinalize(this);
        ((IDisposable)_stream).Dispose();
    }
}

public class RpfTocOffsets
{
    public ulong ParamsOffset { get; set; }
    public ulong ParamDataOffset { get; set; }
    public ulong SectionInfosOffset { get; set; }
    public ulong SectionEntryIndicesOffset { get; set; }
    public ulong SectionEntriesOffset { get; set; }
    public ulong TrailingIndicesOffset { get; set; }

    public ulong TrailingSectionEntriesOffset { get; set; }
}

public enum CryptoOperation
{
    EncryptDecrypt,
    EncryptOnly,
    DecryptOnly,
}