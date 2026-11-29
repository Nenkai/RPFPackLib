//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

using System.Buffers.Binary;

namespace RPFPackLib.Crypto.TransformIT;

public class TFITWhitebox<TWhitebox> where TWhitebox : TFITWhitebox<TWhitebox>
{
    public const int NUM_ROUNDS = 16;

    public const int InputDecodeRawSize = NUM_ROUNDS * 256;
    public const int RoundsTableRawSize = NUM_ROUNDS * 256 * 4;

    public static byte[][] InputDecode { get; private set; } = new byte[NUM_ROUNDS][];
    public static uint[][] RoundsTable { get; private set; } = new uint[NUM_ROUNDS][];

    public static void Load(byte[][] inputDecode, uint[][] round)
    {
        if (inputDecode == null || inputDecode.Length != NUM_ROUNDS)
            throw new ArgumentException("expected 16 input decode tables");
        if (round == null || round.Length != NUM_ROUNDS)
            throw new ArgumentException("expected 16 round tables");

        for (int i = 0; i < NUM_ROUNDS; i++)
        {
            if (inputDecode[i]?.Length != 256) 
                throw new ArgumentException($"InputDecode[{i}] must be 256 bytes");
            if (round[i]?.Length != 256) 
                throw new ArgumentException($"Round[{i}] must be 256 dwords");

            InputDecode[i] = inputDecode[i];
            RoundsTable[i] = round[i];
        }
    }

    public static void LoadFromFiles(string inputDecodePath, string roundsTablePath)
    {
        byte[] inputDecodeRaw = File.ReadAllBytes(inputDecodePath);
        byte[] roundsTableRaw = File.ReadAllBytes(roundsTablePath);
        LoadFromRaw(inputDecodeRaw, roundsTableRaw);
    }

    public static void LoadFromFile(string combinedPath)
    {
        using var stream = File.OpenRead(combinedPath);
        LoadFromStream(stream);
    }

    public static void LoadFromStream(Stream stream)
    {
        byte[] inputDecodeRaw = new byte[InputDecodeRawSize];
        stream.ReadExactly(inputDecodeRaw);

        byte[] roundsTableRaw = new byte[RoundsTableRawSize];
        stream.ReadExactly(roundsTableRaw);

        LoadFromRaw(inputDecodeRaw, roundsTableRaw);
    }

    private static void LoadFromRaw(byte[] inputDecodeRaw, byte[] roundsTableRaw)
    {
        var inputDecode = new byte[NUM_ROUNDS][];
        for (int i = 0; i < NUM_ROUNDS; i++)
            inputDecode[i] = inputDecodeRaw.AsSpan(i * 256, 256).ToArray();

        var round = new uint[NUM_ROUNDS][];
        for (int i = 0; i < NUM_ROUNDS; i++)
        {
            round[i] = new uint[256];
            for (int j = 0; j < 256; j++)
            {
                int offset = (i * 256 + j) * 4;
                round[i][j] = BinaryPrimitives.ReadUInt32LittleEndian(roundsTableRaw.AsSpan(offset, 4));
            }
        }

        Load(inputDecode, round);
    }
}
