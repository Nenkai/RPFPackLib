//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

namespace RPFPackLib.Crypto.TransformIT;

public class TFITWhiteboxCtrAes : TFITWhitebox<TFITWhiteboxCtrAes>
{
    public const int BLOCK_SIZE = 16;
    private const int MAX_BATCH_BLOCKS = 1024;

    public static void ProcessBlock(TFITAesCtrContext ctx, ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (input.Length < BLOCK_SIZE || output.Length < BLOCK_SIZE)
            throw new ArgumentException("Input & output must be at least 16 bytes");

        var rk = ctx.RoundKeys;
        var in_ = InputDecode;
        var rounds = RoundsTable;

        uint v0 = rk[0] ^ ((uint)in_[0][input[0]] << 24) ^ ((uint)in_[1][input[1]] << 16) ^ ((uint)in_[2][input[2]] << 8) ^ in_[3][input[3]];
        uint v1 = rk[1] ^ ((uint)in_[4][input[4]] << 24) ^ ((uint)in_[5][input[5]] << 16) ^ ((uint)in_[6][input[6]] << 8) ^ in_[7][input[7]];
        uint v2 = rk[2] ^ ((uint)in_[8][input[8]] << 24) ^ ((uint)in_[9][input[9]] << 16) ^ ((uint)in_[10][input[10]] << 8) ^ in_[11][input[11]];
        uint v3 = rk[3] ^ ((uint)in_[12][input[12]] << 24) ^ ((uint)in_[13][input[13]] << 16) ^ ((uint)in_[14][input[14]] << 8) ^ in_[15][input[15]];

        int rkIndex = 4;
        for (int round = 0; round < 13; round++)
        {
            uint t0 = rk[rkIndex + 0] ^ rounds[0][v0 >> 24]  ^ rounds[5][(v1 >> 16) & 0xFF]  ^ rounds[10][(v2 >> 8) & 0xFF] ^ rounds[15][v3 & 0xFF];
            uint t1 = rk[rkIndex + 1] ^ rounds[4][v1 >> 24]  ^ rounds[9][(v2 >> 16) & 0xFF]  ^ rounds[14][(v3 >> 8) & 0xFF] ^ rounds[3][v0 & 0xFF];
            uint t2 = rk[rkIndex + 2] ^ rounds[8][v2 >> 24]  ^ rounds[13][(v3 >> 16) & 0xFF] ^ rounds[2][(v0 >> 8) & 0xFF]  ^ rounds[7][v1 & 0xFF];
            uint t3 = rk[rkIndex + 3] ^ rounds[12][v3 >> 24] ^ rounds[1][(v0 >> 16) & 0xFF]  ^ rounds[6][(v1 >> 8) & 0xFF]  ^ rounds[11][v2 & 0xFF];
            v0 = t0; v1 = t1; v2 = t2; v3 = t3;
            rkIndex += 4;
        }

        var outTab = ctx.OutputTables;
        output[0]  = outTab[0][v0 >> 24]; 
        output[1]  = outTab[1][(v1 >> 16) & 0xFF];
        output[2]  = outTab[2][(v2 >> 8) & 0xFF]; 
        output[3]  = outTab[3][v3 & 0xFF];
        output[4]  = outTab[4][v1 >> 24]; 
        output[5]  = outTab[5][(v2 >> 16) & 0xFF];
        output[6]  = outTab[6][(v3 >> 8) & 0xFF]; 
        output[7]  = outTab[7][v0 & 0xFF];
        output[8]  = outTab[8][v2 >> 24]; 
        output[9]  = outTab[9][(v3 >> 16) & 0xFF];
        output[10] = outTab[10][(v0 >> 8) & 0xFF]; 
        output[11] = outTab[11][v1 & 0xFF];
        output[12] = outTab[12][v3 >> 24]; 
        output[13] = outTab[13][(v0 >> 16) & 0xFF];
        output[14] = outTab[14][(v1 >> 8) & 0xFF]; 
        output[15] = outTab[15][v2 & 0xFF];
    }

    private static void IncrementCounter(byte[] counter, int counterSize)
    {
        int lo = BLOCK_SIZE - counterSize;
        for (int i = BLOCK_SIZE - 1; i >= lo; i--)
        {
            if (++counter[i] != 0)
                break;
        }
    }

    public static void Crypt(TFITAesCtrContext ctx, ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (output.Length < input.Length)
            throw new ArgumentException("Output length must be equal to input's");

        int pos = 0;
        int remaining = input.Length;

        if (ctx.LeftoverCount > 0 && remaining > 0)
        {
            int n = Math.Min(ctx.LeftoverCount, remaining);
            for (int i = 0; i < n; i++)
                output[i] = (byte)(input[i] ^ ctx.Leftover[i]);

            // shift unused keystream to the front
            if (ctx.LeftoverCount > n)
                Buffer.BlockCopy(ctx.Leftover, n, ctx.Leftover, 0, ctx.LeftoverCount - n);

            ctx.LeftoverCount -= n;
            pos += n;
            remaining -= n;
        }

        Span<byte> ks = stackalloc byte[MAX_BATCH_BLOCKS * BLOCK_SIZE];
        int totalBlocks = (remaining + BLOCK_SIZE - 1) / BLOCK_SIZE;

        while (remaining > 0)
        {
            int blocks = Math.Min(totalBlocks, MAX_BATCH_BLOCKS);
            for (int b = 0; b < blocks; b++)
            {
                ctx.Counter.CopyTo(ks.Slice(b * BLOCK_SIZE, BLOCK_SIZE));
                IncrementCounter(ctx.Counter, ctx.CounterSize);
            }

            for (int b = 0; b < blocks; b++)
            {
                var blk = ks.Slice(b * BLOCK_SIZE, BLOCK_SIZE);
                ProcessBlock(ctx, blk, blk);
            }

            int n = Math.Min(remaining, blocks * BLOCK_SIZE);
            for (int i = 0; i < n; i++)
                output[pos + i] = (byte)(input[pos + i] ^ ks[i]);

            if (totalBlocks == blocks)
            {
                int left = blocks * BLOCK_SIZE - remaining;
                ctx.LeftoverCount = left;
                if (left > 0)
                    ks.Slice(remaining, left).CopyTo(ctx.Leftover);
            }

            totalBlocks -= blocks;
            remaining -= n;
            pos += n;
        }
    }

    public static void Crypt(TFITAesCtrContext ctx, Span<byte> data) 
        => Crypt(ctx, data, data);
}