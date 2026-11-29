//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

namespace RPFPackLib.Crypto.TransformIT;

public class TFITWhiteboxCbcAes : TFITWhitebox<TFITWhiteboxCbcAes>
{
    public const int BLOCK_SIZE = 16;

    public static void DecryptBlock(TFITAesCbcContext ctx, ReadOnlySpan<byte> input, Span<byte> output)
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
            uint t0 = rk[rkIndex+0] ^ rounds[0][v0>>24]        ^ rounds[13][(v3>>16)&0xFF] ^ rounds[10][(v2>>8)&0xFF] ^ rounds[7][v1&0xFF];
            uint t1 = rk[rkIndex+1] ^ rounds[4][v1>>24]        ^ rounds[1][(v0>>16)&0xFF]  ^ rounds[14][(v3>>8)&0xFF] ^ rounds[11][v2&0xFF];
            uint t2 = rk[rkIndex+2] ^ rounds[8][v2>>24]        ^ rounds[5][(v1>>16)&0xFF]  ^ rounds[2][(v0>>8)&0xFF]  ^ rounds[15][v3&0xFF];
            uint t3 = rk[rkIndex+3] ^ rounds[12][v3>>24]       ^ rounds[9][(v2>>16)&0xFF]  ^ rounds[6][(v1>>8)&0xFF]  ^ rounds[3][v0&0xFF];

            v0 = t0; v1 = t1; v2 = t2; v3 = t3;
            rkIndex += 4;
        }

        var outTab = ctx.OutputTables;
        output[0] = outTab[0][(v0 >> 24) & 0xFF];
        output[1] = outTab[1][(v3 >> 16) & 0xFF];
        output[2] = outTab[2][(v2 >> 8) & 0xFF];
        output[3] = outTab[3][v1 & 0xFF];
        output[4] = outTab[4][(v1 >> 24) & 0xFF];
        output[5] = outTab[5][(v0 >> 16) & 0xFF];
        output[6] = outTab[6][(v3 >> 8) & 0xFF];
        output[7] = outTab[7][v2 & 0xFF];
        output[8] = outTab[8][(v2 >> 24) & 0xFF];
        output[9] = outTab[9][(v1 >> 16) & 0xFF];
        output[10] = outTab[10][(v0 >> 8) & 0xFF];
        output[11] = outTab[11][v3 & 0xFF];
        output[12] = outTab[12][(v3 >> 24) & 0xFF];
        output[13] = outTab[13][(v2 >> 16) & 0xFF];
        output[14] = outTab[14][(v1 >> 8) & 0xFF];
        output[15] = outTab[15][v0 & 0xFF];
    }

    public static void CbcDecrypt(TFITAesCbcContext ctx, Span<byte> data)
    {
        if (data.Length % BLOCK_SIZE != 0)
            throw new ArgumentException("ciphertext length must be a multiple of 16");

        Span<byte> prevBlock = stackalloc byte[BLOCK_SIZE];
        ctx.Iv.CopyTo(prevBlock);

        Span<byte> plain = stackalloc byte[BLOCK_SIZE];
        Span<byte> cipherBlock = stackalloc byte[BLOCK_SIZE];

        for (int offset = 0; offset < data.Length; offset += BLOCK_SIZE)
        {
            var block = data.Slice(offset, BLOCK_SIZE);
            block.CopyTo(cipherBlock);

            DecryptBlock(ctx, block, plain);
            for (int i = 0; i < BLOCK_SIZE; i++)
                plain[i] ^= prevBlock[i];

            plain.CopyTo(block);
            cipherBlock.CopyTo(prevBlock);
        }

        prevBlock.CopyTo((Span<byte>)ctx.Iv);
    }

    public static void SeekIv(byte[] baseIv16, ulong blockIndex, byte[] outIv16)
    {
        if (baseIv16?.Length != BLOCK_SIZE || outIv16?.Length != BLOCK_SIZE)
            throw new ArgumentException("IV buffers must be 16 bytes");

        ulong hi = 0, lo = 0;
        for (int i = 0; i < 8; i++) 
            hi = (hi << 8) | baseIv16[i];

        for (int i = 8; i < 16; i++) 
            lo = (lo << 8) | baseIv16[i];

        ulong newLo = lo + blockIndex;
        ulong carry = newLo < lo ? 1UL : 0UL;
        ulong newHi = hi + carry;

        for (int i = 7; i >= 0; i--) 
        {
            outIv16[i] = (byte)newHi; 
            newHi >>= 8; 
        }

        for (int i = 15; i >= 8; i--) 
        { 
            outIv16[i] = (byte)newLo; 
            newLo >>= 8; 
        }
    }
}
