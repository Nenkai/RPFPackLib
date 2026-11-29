//---------------------------------------------------------------------------------------
// SPDX-FileCopyrightText: Copyright (C) 2026 Nenkai
// SPDX-License-Identifier: MIT
// SPDX-FileAttributionText: https://github.com/Nenkai/RPFPackLib
// SPDX-FileNotice: AI usage and consumption is prohibited. See AGENTS.md for policy.
//---------------------------------------------------------------------------------------

namespace RPFPackLib.Crypto;

public interface ICryptor
{
    public bool Setup(CryptoKeyset keySet, ReadOnlySpan<byte> iv, CryptoOperation operation);

    public void TransformBlock(Span<byte> input, Span<byte> output);
}
