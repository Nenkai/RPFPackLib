//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

using RPFPackLib.Sections;

using System.Buffers;

namespace RPFPackLib.Crypto;

public class RpfZoneCryptoContext
{
    private readonly RpfCryptoContext _context;

    private readonly long _headEnd;   // [0, _headEnd)
    private readonly long _bodyEnd;   // [_headEnd, _bodyEnd)
    private readonly long _tailEnd;   // [_bodyEnd, _tailEnd)

    private readonly long _encryptedBodyLength; // Encrypted bytes
    private readonly long _ignoredBodyLength;   // Number of bytes to ignore after

    private long _position;

    public RpfZoneCryptoContext(CryptoParams cryptoParams, RpfCryptoZones zones, long span)
    {
        _context = RpfCryptoContext.CreateContext(cryptoParams);

        _headEnd = Math.Min((long)zones.EncryptedHeadLength, span);

        _bodyEnd = Math.Max(_headEnd, Math.Max(0, span - (long)zones.EncryptedTailLength));

        _tailEnd = span;
        _encryptedBodyLength = (long)zones.EncryptedBodyLength;
        _ignoredBodyLength = (long)zones.IgnoredBodyLength;
    }

    public long Position => _position;

    public void Decrypt(Span<byte> buffer)
    {
        int offset = 0;

        while (offset < buffer.Length)
        {
            long bytesLeft = buffer.Length - offset;
            long numToDecrypt;
            bool spanEncrypted;

            if (_position < _headEnd) // Decrypt header
            {
                numToDecrypt = Math.Min(bytesLeft, _headEnd - _position);
                spanEncrypted = true;
            }
            else if (_position < _bodyEnd)
            {
                long bodyLeft = Math.Min(bytesLeft, _bodyEnd - _position);
                long cycleLength = _encryptedBodyLength + _ignoredBodyLength;

                if (cycleLength == 0) // Whole body is encrypted?
                {
                    numToDecrypt = bodyLeft;
                    spanEncrypted = true;
                }
                else
                {
                    long cycleOffset = (_position - _headEnd) % cycleLength;
                    if (cycleOffset < _encryptedBodyLength)
                    {
                        numToDecrypt = Math.Min(bodyLeft, _encryptedBodyLength - cycleOffset);
                        spanEncrypted = true;
                    }
                    else
                    {
                        numToDecrypt = Math.Min(
                            bodyLeft,
                            cycleLength - cycleOffset);

                        spanEncrypted = false;
                    }
                }
            }
            else if (_position < _tailEnd) // Decrypt tail
            {
                numToDecrypt = Math.Min(bytesLeft, _tailEnd - _position);
                spanEncrypted = true;
            }
            else // We are done here.
            {
                return;
            }

            if (numToDecrypt <= 0)
                throw new InvalidOperationException($"Decryption error @ 0x{_position:X}");

            Span<byte> run = buffer.Slice(offset, (int)numToDecrypt);

            if (spanEncrypted)
                _context.Cryptor!.TransformBlock(run, run);
            else
                AdvanceCrypto(numToDecrypt);

            offset += (int)numToDecrypt;
            _position += numToDecrypt;
        }
    }

    private void AdvanceCrypto(long count)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(0x10000);

        try
        {
            while (count > 0)
            {
                int length = (int)Math.Min(count, buffer.Length);

                var slice = buffer.AsSpan(0, length);
                slice.Clear();

                _context.Cryptor!.TransformBlock(slice, slice);

                count -= length;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}